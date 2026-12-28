//! HTTP request routing for both plaintext and TLS-terminated TCP inbounds.

mod config;
mod headers;
mod multiplex;
#[cfg(test)]
mod tests;
mod upstream;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use http::{Request, Response, StatusCode};
use http_body_util::Either;
#[cfg(test)]
use hyper::server::conn::http2;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{io::AsyncReadExt, time::timeout};
#[cfg(test)]
use tokio_util::sync::CancellationToken;

use crate::{
    async_stream::AsyncStream,
    prepend_stream::PrependStream,
    resources::ResourceScope,
    tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult},
};

use config::Action;
pub use config::{HttpConfig, Target};
use upstream::{Body, Input};

type Reply = Either<Body, crate::xhttp::ResponseBody>;

const HEADER_LIMIT: usize = 64 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct HttpRouter {
    config: Arc<HttpConfig>,
    resources: Arc<ResourceScope>,
    h2_windows: Option<(u32, u32)>,
}

#[derive(Clone)]
struct Session {
    router: HttpRouter,
    endpoints: crate::xhttp::Endpoints,
    destination: Option<SocketAddr>,
}

impl HttpRouter {
    pub fn new(mut config: HttpConfig, resources: Arc<ResourceScope>) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            h2_windows: h2_windows(&mut config),
            config: Arc::new(config),
            resources,
        })
    }
}

#[async_trait]
impl TcpServerHandler for HttpRouter {
    async fn setup_server_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let endpoints = crate::xhttp::Endpoints::from_stream(stream.as_ref());
        let session = Session {
            router: self.clone(),
            destination: stream.proxy_destination().or(endpoints.local),
            endpoints,
        };
        let mut prefix = [0; 4];
        timeout(HEADER_TIMEOUT, stream.read_exact(&mut prefix)).await??;
        let h2 = &prefix == b"PRI ";
        if stream.tls_cipher_suite().is_some() {
            check_alpn(h2, stream.tls_alpn())?;
        }
        let stream = PrependStream::new(stream, Some(Box::new(prefix)));
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if session.serve(Box::new(stream), h2).await.is_err() {
                log::debug!("HTTP router connection ended with an error");
            }
        })))
    }
}

fn check_alpn(h2: bool, alpn: Option<&[u8]>) -> io::Result<()> {
    match (h2, alpn) {
        (true, Some(b"h2")) | (false, None | Some(b"http/1.1")) => Ok(()),
        _ => Err(io::Error::other("HTTP preface conflicts with TLS ALPN")),
    }
}

impl Session {
    async fn serve(self, stream: Box<dyn AsyncStream>, h2: bool) -> io::Result<()> {
        if h2 {
            return self.serve_h2(stream).await;
        }
        let service = service_fn(move |request| self.clone().handle(request));
        h1_builder()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(io::Error::other)
    }

    async fn handle(self, mut request: Request<Incoming>) -> io::Result<Response<Reply>> {
        let action = self.select(&mut request);
        let Some(Action::Forward(target)) = action else {
            return local_response(action).map(|response| response.map(Either::Left));
        };
        if let Some(server) = target.direct_http() {
            return server
                .handle_h1(request, self.endpoints)
                .await
                .map(|response| response.map(Either::Right));
        }
        Ok(self
            .forward(target, request.map(Input::Hyper))
            .await
            .map(Either::Left))
    }

    fn select<B>(&self, request: &mut Request<B>) -> Option<&Action> {
        let action = headers::select(&self.router.config, request)?;
        headers::request(request.headers_mut())?;
        if let Action::Forward(target) = action
            && target.lifetime.is_cancelled()
        {
            static RETIRED: Action = Action::Error { status: 503 };
            return Some(&RETIRED);
        }
        Some(action)
    }

    async fn forward(&self, target: &Target, request: Request<Input>) -> Response<Body> {
        let Some(permit) = self.router.resources.try_stream() else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let socket = match target.connect(self.endpoints.peer, self.destination).await {
            Err(_) if target.lifetime.is_cancelled() => {
                return empty(StatusCode::SERVICE_UNAVAILABLE);
            }
            Err(_) => return empty(StatusCode::BAD_GATEWAY),
            Ok(socket) => socket,
        };
        match upstream::request(socket, request, permit).await {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                empty(StatusCode::GATEWAY_TIMEOUT)
            }
            Err(_) => empty(StatusCode::BAD_GATEWAY),
            Ok(response) => response,
        }
    }
}

fn local_response(action: Option<&Action>) -> io::Result<Response<Body>> {
    match action {
        Some(Action::Error { status }) => Ok(empty(
            StatusCode::from_u16(*status).map_err(io::Error::other)?,
        )),
        Some(Action::Redirect { status, location }) => Response::builder()
            .status(*status)
            .header(http::header::LOCATION, location.as_str())
            .body(Body::default())
            .map_err(io::Error::other),
        _ => Ok(empty(StatusCode::BAD_REQUEST)),
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::default();
    *response.status_mut() = status;
    response
}

fn h1_builder() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .max_buf_size(HEADER_LIMIT)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    builder
}

fn h2_windows(config: &mut HttpConfig) -> Option<(u32, u32)> {
    config
        .targets_mut()
        .filter_map(|target| target.direct_http()?.h2_windows())
        .reduce(|(s, c), (next_s, next_c)| (s.min(next_s), c.min(next_c)))
}
