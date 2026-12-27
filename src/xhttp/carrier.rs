use std::{
    io,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use h3::ConnectionState;
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::stream::{Body, Memory, Reader, Tasks, Upload, UploadSignal, UploadWatch, Writer, pipe};
use crate::http2::transport::TransportErrors;
use crate::{
    async_stream::AsyncStream, config::xhttp::XhttpVersion, tcp::carrier_dialer::QuicCarrier,
};

mod connect;
mod request;
type Terminal = Arc<OnceLock<Arc<io::Error>>>;
type H3Sender = h3::client::SendRequest<super::h3::Opener, Bytes>;

pub struct Reservation(Option<super::h3::Bidi>);

#[derive(Clone)]
pub(super) struct ReceiveGuard {
    _owner: Arc<dyn Send + Sync>,
}

impl ReceiveGuard {
    pub fn new(owner: impl Send + Sync + 'static) -> Self {
        Self {
            _owner: Arc::new(owner),
        }
    }
}

struct H2Body {
    stream: h2::RecvStream,
    in_flight: usize,
    // Field order returns receive credit before the guard releases admission.
    _guard: Option<ReceiveGuard>,
}

impl Drop for H2Body {
    fn drop(&mut self) {
        // RecvStream drops queued DATA, but not a polled chunk blocked on our pipe.
        let _ = self.stream.flow_control().release_capacity(self.in_flight);
    }
}

pub(super) struct Reserved {
    timeouts: Timeouts,
    reservation: Reservation,
}
#[derive(Clone, Copy)]
pub struct Timeouts {
    headers: Duration,
    upload_idle: Option<Duration>,
}

impl Timeouts {
    pub fn headers(timeout: Duration) -> Self {
        Self {
            headers: timeout,
            upload_idle: None,
        }
    }

    pub fn packet(headers: Duration, upload: Duration) -> Self {
        Self {
            headers,
            upload_idle: Some(upload),
        }
    }

    pub(super) fn reserved(self, reservation: Reservation) -> Reserved {
        Reserved {
            timeouts: self,
            reservation,
        }
    }
    async fn wait_response<B>(
        self,
        response: impl Future<Output = io::Result<Response<B>>>,
    ) -> io::Result<Response<B>> {
        let response = match self.upload_idle {
            None => tokio::time::timeout(self.headers, response).await?,
            Some(_) => response.await,
        }?;
        if self.upload_idle.is_some() && response.status() != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "XHTTP packet status {}",
                response.status()
            )));
        }
        Ok(response)
    }
    async fn response<B>(
        self,
        response: impl Future<Output = io::Result<Response<B>>>,
        upload: Option<UploadWatch>,
        cancel: &CancellationToken,
    ) -> io::Result<Response<B>> {
        let response = self.wait_response(response);
        let uploaded = async {
            if let Some((upload, timeout)) = upload.zip(self.upload_idle) {
                upload.wait(timeout).await?;
            }
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            biased;
            _result = async { tokio::try_join!(response, uploaded).map(|(response, ())| response) } => _result,
            _ = cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

enum Sender {
    Browser(Arc<super::browser::Bridge>),
    H1(tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Body>>),
    H2 {
        sender: h2::client::SendRequest<Bytes>,
        errors: TransportErrors,
        terminal: Terminal,
        downloads: Arc<tokio::sync::Semaphore>,
    },
    H3 {
        sender: H3Sender,
        opener: super::h3::Opener,
        headers: tokio::sync::Mutex<()>,
    },
}

pub struct Carrier {
    sender: Sender,
    retired: AtomicBool,
    _tasks: Tasks,
    _quic: Option<QuicCarrier>,
}

impl Carrier {
    pub(super) fn browser(bridge: Arc<super::browser::Bridge>) -> Arc<Self> {
        Arc::new(Self {
            sender: Sender::Browser(bridge),
            retired: AtomicBool::new(false),
            _tasks: Tasks::new(),
            _quic: None,
        })
    }

    #[cfg(test)]
    pub async fn tcp(
        stream: Box<dyn AsyncStream>,
        version: XhttpVersion,
        header_limit: usize,
    ) -> io::Result<Arc<Self>> {
        Self::tcp_with_windows(
            stream,
            version,
            header_limit,
            crate::config::xhttp::XhttpLimits::default().h2_windows(),
        )
        .await
    }

    #[cfg(test)]
    pub async fn tcp_with_windows(
        stream: Box<dyn AsyncStream>,
        version: XhttpVersion,
        header_limit: usize,
        windows: (u32, u32),
    ) -> io::Result<Arc<Self>> {
        Self::tcp_with_keep_alive(stream, version, header_limit, windows, None).await
    }

    fn terminal_error(&self) -> Option<io::Error> {
        let Sender::H2 { terminal, .. } = &self.sender else {
            return None;
        };
        terminal
            .get()
            .map(|error| io::Error::new(error.kind(), error.clone()))
    }

    pub(super) async fn failed(&self) -> io::Error {
        if !matches!(&self.sender, Sender::H2 { .. }) {
            return std::future::pending().await;
        }
        self._tasks.cancel.cancelled().await;
        self.terminal_error()
            .unwrap_or_else(|| io::ErrorKind::ConnectionAborted.into())
    }

    pub fn closed(&self) -> bool {
        if self.retired.load(Ordering::Relaxed) || self._tasks.cancel.is_cancelled() {
            return true;
        }
        match &self.sender {
            Sender::Browser(_) => false,
            Sender::H1(sender) => sender.try_lock().is_ok_and(|s| s.is_closed()),
            Sender::H2 { sender, .. } => matches!(
                sender
                    .clone()
                    .poll_ready(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Ready(Err(_))
            ),
            Sender::H3 { sender, .. } => self.quic_closed(sender),
        }
    }

    fn quic_closed(&self, sender: &H3Sender) -> bool {
        sender.is_closing()
            || sender.get_conn_error().is_some()
            || self
                ._quic
                .as_ref()
                .unwrap()
                .connection
                .close_reason()
                .is_some()
    }
    pub(super) fn reusable_h1(&self) -> bool {
        matches!(self.sender, Sender::H1(_)) && !self.closed()
    }

    pub fn capacity(&self, limit: usize) -> usize {
        match &self.sender {
            Sender::H1(_) => 1,
            Sender::H2 { sender, .. } => limit.min(sender.current_max_send_streams()),
            Sender::H3 { .. } | Sender::Browser(_) => limit,
        }
    }

    pub fn admit_download(&self) -> io::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        match &self.sender {
            Sender::H2 { downloads, .. } => downloads
                .clone()
                .try_acquire_owned()
                .map(Some)
                .map_err(|_| crate::resources::exhausted()),
            _ => Ok(None),
        }
    }

    pub fn try_reserve(&self) -> io::Result<Option<Reservation>> {
        if self.closed() {
            return Ok(None);
        }
        let Sender::H3 { opener, .. } = &self.sender else {
            return Ok(Some(Reservation(None)));
        };
        match opener
            .clone()
            .poll_reserve(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(Ok(stream)) => Ok(Some(Reservation(Some(stream)))),
            std::task::Poll::Ready(Err(error)) => {
                self.retired.store(true, Ordering::Relaxed);
                Err(io::Error::other(error))
            }
            std::task::Poll::Pending => Ok(None),
        }
    }

    pub async fn reserve(&self) -> io::Result<Reservation> {
        if self.closed() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let Sender::H3 { opener, .. } = &self.sender else {
            return Ok(Reservation(None));
        };
        let mut opener = opener.clone();
        futures::future::poll_fn(|cx| opener.poll_reserve(cx))
            .await
            .map(|stream| Reservation(Some(stream)))
            .map_err(io::Error::other)
    }

    #[cfg(test)]
    pub async fn request(
        self: &Arc<Self>,
        request: Request<Body>,
        memory: Memory,
        tasks: &Tasks,
        header_timeout: Duration,
    ) -> io::Result<Response<Reader>> {
        let reservation = tokio::time::timeout(header_timeout, self.reserve()).await??;
        self.request_reserved(
            request,
            memory,
            tasks,
            Timeouts::headers(header_timeout).reserved(reservation),
        )
        .await
    }
}

pub async fn receive_hyper(
    mut body: hyper::body::Incoming,
    mut writer: Writer,
    eof: Option<tokio_util::sync::CancellationToken>,
) {
    let result: io::Result<()> = async {
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                writer.write_all(&data).await?;
            }
        }
        if let Some(eof) = eof {
            eof.cancel();
        }
        writer.shutdown().await
    }
    .await;
    if let Err(error) = result {
        log::debug!("XHTTP H1 body failed: {error}");
        writer.fail(error).await;
    }
}

pub async fn receive_h2(body: h2::RecvStream, writer: Writer) {
    receive_h2_with_errors(
        H2Body {
            stream: body,
            in_flight: 0,
            _guard: None,
        },
        writer,
        &TransportErrors::default(),
    )
    .await;
}

async fn receive_h2_with_errors(mut body: H2Body, mut writer: Writer, errors: &TransportErrors) {
    let result: io::Result<()> = async {
        while let Some(data) = body.stream.data().await {
            let data = data.map_err(|error| errors.map(error))?;
            body.in_flight = data.len();
            writer.write_all(&data).await?;
            body.stream
                .flow_control()
                .release_capacity(data.len())
                .map_err(|error| errors.map(error))?;
            body.in_flight = 0;
        }
        writer.shutdown().await
    }
    .await;
    if let Err(error) = result {
        log::debug!("XHTTP H2 body failed: {error}");
        writer.fail(error).await;
    }
}

pub async fn send_h2(body: Body, mut send: h2::SendStream<Bytes>) -> io::Result<()> {
    send_h2_tracked(body, &mut send, None, &TransportErrors::default())
        .await
        .map_err(H2SendError::into_io)
}

#[derive(Debug)]
enum H2SendError {
    Local(io::Error),
    Stream(io::Error),
}

impl H2SendError {
    fn into_io(self) -> io::Error {
        match self {
            Self::Local(error) | Self::Stream(error) => error,
        }
    }

    fn peer_sent_no_error(&self, send: &mut h2::SendStream<Bytes>) -> bool {
        // poll_capacity can return None and send_data can return a local stream-state error.
        // Consult the stream's reason without hiding errors from the body producer.
        matches!(self, Self::Stream(_))
            && matches!(
                send.poll_reset(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Ready(Ok(h2::Reason::NO_ERROR))
            )
    }
}

async fn send_h2_tracked(
    mut body: Body,
    send: &mut h2::SendStream<Bytes>,
    mut upload: Option<Upload>,
    errors: &TransportErrors,
) -> Result<(), H2SendError> {
    while let Some(frame) = next_frame(&mut body, send, errors).await? {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let end = hyper::body::Body::is_end_stream(&body);
        if send_data(send, data, end, upload.as_ref(), errors).await? {
            finish_upload(&mut upload);
            return Ok(());
        }
    }
    send.send_data(Bytes::new(), true)
        .map_err(|error| H2SendError::Stream(errors.map(error)))?;
    finish_upload(&mut upload);
    Ok(())
}
async fn next_frame(
    body: &mut Body,
    send: &mut h2::SendStream<Bytes>,
    errors: &TransportErrors,
) -> Result<Option<hyper::body::Frame<Bytes>>, H2SendError> {
    let frame = tokio::select! {
        _frame = body.frame() => _frame,
        _reset = futures::future::poll_fn(|cx| send.poll_reset(cx)) => {
            let error = match _reset {
                Ok(reason) => io::Error::other(format!("XHTTP H2 stream reset: {reason}")),
                Err(error) => errors.map(error),
            };
            return Err(H2SendError::Stream(error));
        }
    };
    frame.transpose().map_err(H2SendError::Local)
}
async fn capacity(
    send: &mut h2::SendStream<Bytes>,
    errors: &TransportErrors,
) -> Result<usize, H2SendError> {
    futures::future::poll_fn(|cx| send.poll_capacity(cx))
        .await
        .ok_or_else(|| H2SendError::Stream(io::ErrorKind::BrokenPipe.into()))?
        .map_err(|error| H2SendError::Stream(errors.map(error)))
}
async fn send_data(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    final_frame: bool,
    upload: Option<&Upload>,
    errors: &TransportErrors,
) -> Result<bool, H2SendError> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = capacity(send, errors).await?;
        let len = capacity.min(data.len());
        if len == 0 {
            continue;
        }
        // Known-length peers may respond and reset immediately after the final bytes.
        let end = len == data.len() && final_frame;
        send.send_data(data.split_to(len), end)
            .map_err(|error| H2SendError::Stream(errors.map(error)))?;
        if let Some(upload) = &upload {
            upload.activity.touch();
        }
        if end {
            return Ok(true);
        }
    }
    Ok(false)
}
fn finish_upload(upload: &mut Option<Upload>) {
    if let Some(upload) = upload {
        upload.finish();
    }
}

#[cfg(test)]
mod tests;
