use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::HttpVersion;
use crate::http2::client::{H2ClientSession, StreamReservation, format_authority};
use crate::resolver::{Resolver, resolve_single_address};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const PROXY_AUTH_HEADER_PREFIX: &str = "proxy-authorization: basic ";
const CONNECTION_HEADER_PREFIX: &str = "connection: ";
const PROXY_CONNECTION_HEADER_PREFIX: &str = "proxy-connection: ";

async fn authentication_challenge(
    stream: &mut Box<dyn AsyncStream>,
    version: &str,
) -> std::io::Result<()> {
    let response = format!(
        concat!(
            "{} 407 Proxy Authentication Required\r\n",
            "Proxy-Authenticate: Basic realm=\"proxy\"\r\n",
            "Content-Length: 0\r\n",
            "Connection: close\r\n\r\n",
        ),
        version,
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
#[path = "http2/client_proxy_tests.rs"]
mod h2_tests;

mod request;
#[cfg(test)]
mod request_tests;

fn create_http_auth_token(username: &str, password: &str) -> String {
    BASE64.encode(format!("{username}:{password}"))
}

#[derive(Debug)]
pub struct HttpTcpServerHandler {
    auth_token: Option<String>,
    ingress: crate::tcp::ingress::IngressCapability,
    resolver: Arc<dyn Resolver>,
    resources: Arc<crate::resources::ResourceScope>,
}

impl HttpTcpServerHandler {
    pub fn new(
        auth_credentials: Option<(String, String)>,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let auth_token = auth_credentials
            .map(|(username, password)| create_http_auth_token(&username, &password));
        Self {
            auth_token,
            ingress: proxy_selector.into(),
            resolver,
            resources: resources.clone(),
        }
    }
}

#[async_trait]
impl TcpServerHandler for HttpTcpServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let stream_reader = StreamReader::new();
        setup_http_server_stream_inner(
            self.auth_token.as_deref(),
            HttpInput::new(server_stream, stream_reader),
            self.ingress.clone(),
            self.resolver.clone(),
            self.resources.clone(),
        )
        .await
    }
}

pub(crate) struct HttpInput {
    stream: Box<dyn AsyncStream>,
    reader: StreamReader,
}
impl HttpInput {
    pub(crate) fn new(stream: Box<dyn AsyncStream>, reader: StreamReader) -> Self {
        Self { stream, reader }
    }
    fn replay(self) -> Box<dyn AsyncStream> {
        Box::new(crate::prepend_stream::PrependStream::new(
            self.stream,
            self.reader.unparsed_data_owned(),
        ))
    }
}
/// Core HTTP proxy server setup logic.
/// Can be called from HttpTcpServerHandler or MixedTcpServerHandler.
///
/// Takes ownership of `server_stream` and returns it in the result.
pub(crate) async fn setup_http_server_stream_inner(
    auth_token: Option<&str>,
    mut input: HttpInput,
    ingress: crate::tcp::ingress::IngressCapability,
    resolver: Arc<dyn Resolver>,
    resources: Arc<crate::resources::ResourceScope>,
) -> std::io::Result<TcpServerSetupResult> {
    if is_http2_preface(&mut input.stream, &mut input.reader).await? {
        let stream = input.replay();
        let auth = auth_token.map(str::to_owned);
        return Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(error) =
                crate::http2::server::serve(stream, auth, ingress, resolver, &resources).await
            {
                debug!("HTTP/2 proxy connection ended: {error}");
            }
        })));
    }
    let draft = input.request(auth_token).await?;
    Ok(draft.forward(input.stream, ingress))
}
impl HttpForwardDraft {
    fn forward(
        self,
        stream: Box<dyn AsyncStream>,
        ingress: crate::tcp::ingress::IngressCapability,
    ) -> TcpServerSetupResult {
        TcpServerSetupResult::TcpForward {
            remote_location: self.target,
            stream,
            need_initial_flush: self.flush,
            connection_success_response: self.success,
            initial_remote_data: self.prefix,
            connection_failure_response: None,
            ingress,
        }
    }
}

struct HttpForwardDraft {
    target: NetLocation,
    success: Option<Box<[u8]>>,
    prefix: Option<Box<[u8]>>,
    flush: bool,
}
async fn is_http2_preface(
    stream: &mut Box<dyn AsyncStream>,
    reader: &mut StreamReader,
) -> std::io::Result<bool> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    for length in 1..=PREFACE.len() {
        if reader.peek_slice(stream, length).await? != &PREFACE[..length] {
            return Ok(false);
        }
    }
    Ok(true)
}
async fn validate_http_auth_header(
    stream: &mut Box<dyn AsyncStream>,
    version: &str,
    value: &[u8],
    expected: &str,
    message: &'static str,
) -> std::io::Result<()> {
    if !bool::from(value.ct_eq(expected.as_bytes())) {
        debug!("Received incorrect HTTP proxy authentication");
        authentication_challenge(stream, version).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            message,
        ));
    }
    Ok(())
}

pub struct HttpTcpClientHandler {
    auth_header: Option<String>,
    resolver: Option<Arc<dyn Resolver>>,
    version: HttpVersion,
    session: parking_lot::Mutex<Option<H2ClientSession>>,
    network: Option<Arc<dyn Resolver>>,
    session_epoch: crate::atomic::AtomicU64,
    reuse_enabled: AtomicBool,
}

impl std::fmt::Debug for HttpTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTcpClientHandler")
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "[redacted]"),
            )
            .field("resolver", &self.resolver.is_some())
            .field("version", &self.version)
            .finish()
    }
}

impl HttpTcpClientHandler {
    pub(crate) fn with_network(mut self, network: Arc<dyn Resolver>) -> Self {
        self.network = Some(network);
        self
    }

    fn epoch(&self) -> u64 {
        self.network
            .as_ref()
            .map_or(0, |network| network.network_epoch())
    }

    fn current_session(&self) -> Option<H2ClientSession> {
        let mut slot = self.session.lock();
        if self.session_epoch.load(Ordering::Relaxed) != self.epoch() {
            *slot = None;
        }
        slot.clone()
    }

    pub fn new(
        auth_credentials: Option<(String, String)>,
        resolver: Option<Arc<dyn Resolver>>,
        version: HttpVersion,
    ) -> Self {
        let auth_header = auth_credentials.map(|(username, password)| {
            format!("Basic {}", create_http_auth_token(&username, &password))
        });
        Self {
            auth_header,
            resolver,
            version,
            session: parking_lot::Mutex::new(None),
            network: None,
            session_epoch: crate::atomic::AtomicU64::default(),
            reuse_enabled: AtomicBool::new(false),
        }
    }
}
mod client;

#[cfg(test)]
mod network_tests;

#[async_trait]
impl TcpClientHandler for HttpTcpClientHandler {
    async fn prepare_target(
        &self,
        mut target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        if self.resolver.is_some()
            && target.resolved_addr().is_none()
            && target.address().hostname().is_some()
        {
            target.set_resolved(resolve_single_address(resolver, target.location()).await?);
        }
        Ok(target)
    }

    fn validate_alpn(&self, alpn: Option<&[u8]>) -> std::io::Result<()> {
        let valid = match self.version {
            HttpVersion::H1 => true,
            HttpVersion::H2 => alpn == Some(b"h2"),
        };
        if valid {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP proxy version does not match negotiated TLS ALPN",
            ))
        }
    }

    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        if self.version != HttpVersion::H2 {
            return Ok(None);
        }
        self.reuse_enabled.store(true, Ordering::Relaxed);
        let session = self.current_session();
        let Some(session) = session else {
            return Ok(None);
        };
        let Some(reservation) = session.try_reserve() else {
            return Ok(None);
        };
        self.open_h2(session, reservation, target.clone(), true)
            .await
    }

    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if self.version == HttpVersion::H2 {
            return self.connect_h2(client_stream, remote_location).await;
        }
        let connect_location = self.connect_location(remote_location).await?;

        let connect_str = self.connect_request(&connect_location);
        client_stream.write_all(&connect_str.into_bytes()).await?;
        client_stream.flush().await?;

        client::read_response(client_stream).await
    }
}
