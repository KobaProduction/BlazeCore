use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{Request, Response, Version};
use hyper::{
    body::{Body as HttpBody, Frame, Incoming, SizeHint},
    client::conn::{http1, http2},
};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::{net::TcpStream, sync::Notify, time::Duration};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::resources::BudgetPermit;

use super::{HEADER_LIMIT, headers};

/// Hyper's HTTP/2 drivers may spawn additional stream tasks. Tie every task
/// to a single upstream response.
#[derive(Clone)]
pub(super) struct Executor(pub(super) CancellationToken);

impl<F: Future + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, future: F) {
        let cancel = self.0.clone();
        tokio::spawn(async move {
            let _ = cancel.run_until_cancelled(future).await;
        });
    }
}

pub(super) enum Input {
    Hyper(Incoming),
    H2(h2::RecvStream),
}

impl Input {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match self {
            Self::Hyper(body) => Pin::new(body).poll_frame(cx).map_err(io::Error::other),
            Self::H2(body) => {
                let data = std::task::ready!(body.poll_data(cx))
                    .transpose()
                    .map_err(io::Error::other)?;
                let Some(data) = data else {
                    return Poll::Ready(None);
                };
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(io::Error::other)?;
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Body {
    inner: Option<Input>,
    progress: Option<Arc<Notify>>,
    _cancel: Option<DropGuard>,
    _permit: Option<BudgetPermit>,
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let Some(body) = &mut self.inner else {
            return Poll::Ready(None);
        };
        // Do not let trailers reintroduce identity or hop-by-hop fields.
        match body.poll(cx) {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => Poll::Ready(None),
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(progress) = &self.progress {
                    progress.notify_one();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            result => result,
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            Some(Input::Hyper(body)) => body.is_end_stream(),
            Some(Input::H2(body)) => body.is_end_stream(),
            None => true,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Some(Input::Hyper(body)) => body.size_hint(),
            Some(Input::H2(_)) => SizeHint::default(),
            None => SizeHint::with_exact(0),
        }
    }
}

pub(super) async fn request(
    socket: TcpStream,
    request: Request<Input>,
    permit: BudgetPermit,
) -> io::Result<Response<Body>> {
    let tasks = Executor(CancellationToken::new());
    let guard = tasks.0.clone().drop_guard();
    let mut response = wait_response(socket, request, tasks).await?;
    headers::strip_hop_headers(response.headers_mut())
        .ok_or_else(|| io::Error::other("invalid upstream connection headers"))?;
    Ok(response.map(|inner| Body {
        inner: Some(Input::Hyper(inner)),
        progress: None,
        _cancel: Some(guard),
        _permit: Some(permit),
    }))
}

async fn wait_response(
    socket: TcpStream,
    request: Request<Input>,
    tasks: Executor,
) -> io::Result<Response<Incoming>> {
    let progress = Arc::new(Notify::new());
    let request = request.map(|inner| Body {
        inner: Some(inner),
        progress: Some(progress.clone()),
        ..Body::default()
    });
    let response = dispatch(socket, request, tasks);
    tokio::pin!(response);
    loop {
        tokio::select! {
            _result = &mut response => return _result.map_err(io::Error::other),
            _ = progress.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => return Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

async fn dispatch(
    socket: TcpStream,
    request: Request<Body>,
    tasks: Executor,
) -> Result<Response<Incoming>, hyper::Error> {
    if request.version() == Version::HTTP_2 {
        send_h2(socket, request, tasks).await
    } else {
        send_h1(socket, request, tasks).await
    }
}

async fn send_h1(
    socket: TcpStream,
    request: Request<Body>,
    tasks: Executor,
) -> Result<Response<Incoming>, hyper::Error> {
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(HEADER_LIMIT)
        .handshake(TokioIo::new(socket))
        .await?;
    hyper::rt::Executor::execute(&tasks, connection);
    sender.ready().await?;
    sender.send_request(request).await
}

async fn send_h2(
    socket: TcpStream,
    request: Request<Body>,
    tasks: Executor,
) -> Result<Response<Incoming>, hyper::Error> {
    let (mut sender, connection) = http2::Builder::new(tasks.clone())
        .max_header_list_size(HEADER_LIMIT as u32)
        .max_send_buf_size(64 * 1024)
        .handshake(TokioIo::new(socket))
        .await?;
    hyper::rt::Executor::execute(&tasks, connection);
    sender.ready().await?;
    sender.send_request(request).await
}
