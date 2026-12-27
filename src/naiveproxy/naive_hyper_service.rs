//! NaiveProxy server transports and shared flow handling.

mod fallback_file;
mod native_h2;

use crate::resources::ResourceScope;
use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper_util::rt::TokioIo;
use log::debug;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::crypto::CryptoTlsStream;
use crate::resolver::Resolver;
use crate::routing::{ServerStream, run_udp_routing};
use crate::socks_handler::read_location_direct;
use crate::tcp::ingress::{IngressCapability, implicit};
use crate::tcp::tcp_handler::TcpServerSetupResult;
use crate::tcp::tcp_server::run_udp_copy;
use crate::tls_server_handler::NaiveConfig;
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS, UotV1ServerStream, UotV2Stream};

use tokio::io::AsyncReadExt;

use super::naive_padding_stream::{NaivePaddingStream, PaddingDirection, PaddingType};
use super::user_lookup::NaiveUsers;

#[cfg(test)]
fn fixture_users() -> NaiveUsers {
    NaiveUsers::Static(Arc::new(super::UserLookup::new(vec![(
        "test".into(),
        "user".into(),
        "pass".into(),
    )])))
}

#[cfg(test)]
mod h2_test_peer {
    use super::*;
    use tokio_util::task::AbortOnDropHandle;

    pub(super) struct Peer {
        requests: h2::client::SendRequest<Bytes>,
        _client: AbortOnDropHandle<Result<(), h2::Error>>,
        _server: AbortOnDropHandle<io::Result<()>>,
    }

    impl Peer {
        pub(super) async fn new(
            config: Arc<NaiveServiceConfig>,
            builder: &h2::client::Builder,
        ) -> Self {
            let (client, server) = tokio::io::duplex(8192);
            let server = AbortOnDropHandle::new(tokio::spawn(native_h2::serve(server, config)));
            let (requests, client) = builder.handshake(client).await.unwrap();
            Self {
                requests,
                _client: AbortOnDropHandle::new(tokio::spawn(client)),
                _server: server,
            }
        }

        pub(super) async fn request(
            &mut self,
            request: Request<()>,
            end_stream: bool,
        ) -> (Response<h2::RecvStream>, h2::SendStream<Bytes>) {
            std::future::poll_fn(|cx| self.requests.poll_ready(cx))
                .await
                .unwrap();
            let (response, send) = self.requests.send_request(request, end_stream).unwrap();
            (response.await.unwrap(), send)
        }
    }
}

#[cfg(test)]
mod fallback_tests;

struct NaiveServiceConfig {
    resources: Arc<ResourceScope>,
    peer: Option<std::net::SocketAddr>,
    users: NaiveUsers,
    fallback_path: Option<PathBuf>,
    resolver: Arc<dyn Resolver>,
    proxy_selector: Arc<ClientProxySelector>,
    udp_enabled: bool,
    padding_enabled: bool,
    slots: Arc<crate::resources::Budget>,
}

fn empty_body() -> BoxBody<Bytes, io::Error> {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Select the NaiveProxy transport after TLS or REALITY termination.
pub(super) async fn run_naive_service<IO: AsyncStream + 'static>(
    tls_stream: CryptoTlsStream<IO>,
    naive_cfg: &NaiveConfig,
    effective_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,

    resources: &Arc<ResourceScope>,
) -> io::Result<TcpServerSetupResult> {
    let resources = resources.clone();
    if tls_stream.is_reality() || tls_stream.alpn_protocol() == Some(b"h2") {
        let service_config = Arc::new(NaiveServiceConfig::new(
            tls_stream.peer_addr(),
            naive_cfg,
            effective_selector,
            resolver,
            resources,
        ));
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(error) = native_h2::serve(tls_stream, service_config).await {
                debug!("Naive HTTP/2 connection error: {error}");
            }
        })))
    } else {
        fallback_session(tls_stream, naive_cfg.fallback_path.clone(), resources)
    }
}
fn fallback_session<IO: AsyncStream + 'static>(
    tls_stream: CryptoTlsStream<IO>,
    fallback_path: Option<PathBuf>,
    resources: Arc<ResourceScope>,
) -> io::Result<TcpServerSetupResult> {
    Ok(TcpServerSetupResult::Session(Box::pin(async move {
        let service = hyper::service::service_fn(move |req| {
            let path = fallback_path.clone();
            let resources = resources.clone();
            async move { fallback_service(req, path, &resources).await }
        });
        let result = hyper::server::conn::http1::Builder::new()
            .auto_date_header(false)
            .serve_connection(TokioIo::new(tls_stream), service)
            .await;

        if let Err(error) = result {
            debug!("Naive HTTP/1.1 fallback error: {error}");
        }
    })))
}
impl NaiveServiceConfig {
    fn new(
        peer: Option<std::net::SocketAddr>,
        naive_cfg: &NaiveConfig,
        effective_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: Arc<ResourceScope>,
    ) -> Self {
        Self {
            peer,
            users: naive_cfg.users.clone(),
            fallback_path: naive_cfg.fallback_path.clone(),
            resolver,
            proxy_selector: effective_selector,
            udp_enabled: naive_cfg.udp_enabled,
            padding_enabled: naive_cfg.padding_enabled,
            slots: Arc::new(crate::resources::Budget::new(
                resources.limits().max_streams_per_connection,
            )),
            resources,
        }
    }
}

/// Read-only HTTP fallback shared by both transports.
async fn fallback_service<B>(
    req: Request<B>,
    fallback_path: Option<PathBuf>,
    resources: &Arc<ResourceScope>,
) -> Result<Response<BoxBody<Bytes, io::Error>>, Infallible> {
    match *req.method() {
        Method::GET | Method::HEAD => {
            let path = req.uri().path();
            let is_head = req.method() == Method::HEAD;
            let version = req.version();
            debug!("NaiveProxy {version:?}: serving fallback for {path}");
            serve_fallback(path, &fallback_path, is_head, resources).await
        }
        Method::OPTIONS => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("allow", "GET, HEAD, OPTIONS")
            .body(empty_body())
            .unwrap()),
        _ => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(empty_body())
            .unwrap()),
    }
}

/// Serve static files or return 401 Unauthorized
async fn serve_fallback(
    uri_path: &str,
    fallback_path: &Option<PathBuf>,
    is_head: bool,
    resources: &Arc<ResourceScope>,
) -> Result<Response<BoxBody<Bytes, io::Error>>, Infallible> {
    let Some(base_path) = fallback_path else {
        // Return 401 instead of 407 to avoid revealing proxy
        return empty_response(StatusCode::UNAUTHORIZED);
    };
    let Some(permit) = resources.try_stream() else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };

    let request_path = uri_path.trim_start_matches('/').to_owned();
    let root = base_path.clone();
    let open = fallback_file::open(root, request_path, permit).await;
    match open {
        Ok((file_body, file_path, length)) => file_response(file_body, file_path, length, is_head),
        Err(e) if e.kind() == io::ErrorKind::NotFound => empty_response(StatusCode::NOT_FOUND),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            empty_response(StatusCode::FORBIDDEN)
        }
        Err(_) => empty_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
type FallbackResponse = Result<Response<BoxBody<Bytes, io::Error>>, Infallible>;
fn empty_response(status: StatusCode) -> FallbackResponse {
    Ok(Response::builder()
        .status(status)
        .body(empty_body())
        .unwrap())
}
fn file_response(
    file_body: fallback_file::FileBody,
    file_path: PathBuf,
    length: u64,
    is_head: bool,
) -> FallbackResponse {
    let mime = mime_guess::from_path(&file_path)
        .first_or_octet_stream()
        .to_string();

    let body = if is_head {
        empty_body()
    } else {
        file_body.boxed()
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", mime)
        .header("content-length", length)
        .body(body)
        .unwrap())
}

#[cfg(test)]
mod sniff_tests;

/// Handle a single NaiveProxy stream after setup
///
/// This handles both TCP and UDP-over-TCP (UoT) connections.
struct NaiveFlowRoute {
    resolver: Arc<dyn Resolver>,
    proxy_selector: Arc<ClientProxySelector>,
    udp_enabled: bool,
    resources: Arc<ResourceScope>,
}
impl NaiveFlowRoute {
    fn new(config: &NaiveServiceConfig) -> Self {
        Self {
            resolver: config.resolver.clone(),
            proxy_selector: config.proxy_selector.clone(),
            udp_enabled: config.udp_enabled,
            resources: config.resources.clone(),
        }
    }
}
struct TunnelTarget {
    destination: NetLocation,
    prepared: Option<crate::tcp::ingress::PreparedTcp>,
}
mod tunnel;
#[cfg(test)]
use tunnel::handle_naive_stream;
use tunnel::run_naive_tunnel;

#[cfg(test)]
mod h2_lifecycle_tests;
