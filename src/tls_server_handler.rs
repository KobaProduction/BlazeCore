use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use rustc_hash::FxHashMap;

use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};
use crate::naiveproxy::NaiveUsers;
use crate::reality::{RealityServerTarget, setup_reality_server_stream_at};
use crate::resolver::Resolver;
use crate::rustls_connection_util::feed_rustls_server_connection;
use crate::shadow_tls::{
    ParsedClientHello, ShadowTlsServerTarget, read_client_hello, setup_shadowtls_server_stream,
};
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};

use crate::address::NetLocation;

/// Configuration for Vision VLESS inner protocol
#[derive(Debug, Clone)]
pub struct VisionVlessConfig {
    pub(crate) users: crate::vless::vless_server_handler::VlessUsers,
    pub udp_enabled: bool,
    pub fallback: Option<NetLocation>,
    pub(crate) fixed_udp: crate::routing::ingress::fixed::FixedUdpIngress,
    pub(crate) session_udp: crate::routing::ingress::session::SessionUdpIngress,
}

/// Configuration for NaiveProxy inner protocol
#[derive(Debug, Clone)]
pub struct NaiveConfig {
    pub resources: Arc<crate::resources::ResourceScope>,
    pub(crate) users: NaiveUsers,
    pub fallback_path: Option<PathBuf>,
    pub udp_enabled: bool,
    pub padding_enabled: bool,
}

/// What to do after TLS/Reality termination.
///
/// This enum unifies the previous `handler` + `vision_config` pattern into
/// a single field that represents the inner protocol handling.
#[derive(Debug)]
pub enum InnerProtocol {
    /// Normal handler (standard behavior for most protocols like
    /// VMess, VLESS without Vision, Shadowsocks, Trojan, etc.)
    Normal(Box<dyn TcpServerHandler>),

    /// Vision VLESS - specialized VLESS handling with Vision flow control
    VisionVless(VisionVlessConfig),

    /// NaiveProxy - hyper-based HTTP/2 proxy with built-in static file fallback
    Naive(NaiveConfig),
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum TlsServerTarget {
    Tls {
        certificate_source: Option<Arc<crate::certificates::Source>>,
        server_config: Arc<rustls::ServerConfig>,
        /// The effective proxy selector for this TLS target.
        /// This selector is passed to inner handlers at construction and should be used
        /// for routing decisions. For Vision mode, this is passed to the VLESS setup function.
        effective_selector: Arc<ClientProxySelector>,
        /// What to do after TLS termination - normal handler, Vision VLESS, or Naive
        inner_protocol: InnerProtocol,
    },
    ShadowTls(ShadowTlsServerTarget),
    Reality(RealityServerTarget),
    Passthrough(crate::http_router::Target),
    Internal {
        handler: Arc<TlsServerHandler>,
        lifetime: tokio_util::sync::CancellationToken,
    },
}

impl TlsServerTarget {
    fn is_passthrough(&self) -> bool {
        matches!(self, Self::Passthrough(_) | Self::Internal { .. })
    }
}

use std::io;
type Stream = Box<dyn AsyncStream>;
type Setup = io::Result<TcpServerSetupResult>;
type TlsStream = CryptoTlsStream<Stream>;

#[derive(Debug)]
pub(crate) struct TlsRuntime {
    pub(crate) resolver: Arc<dyn Resolver>,
    pub(crate) clock: Arc<crate::clock::RuntimeClock>,
    pub(crate) egress: crate::socket_util::EgressSockets,
}
#[derive(Debug)]
pub struct TlsServerHandler {
    runtime: TlsRuntime,
    has_passthrough: bool,
    sni_targets: FxHashMap<String, TlsServerTarget>,
    default_target: Option<TlsServerTarget>,
    tls_buffer_size: Option<usize>,
}

impl TlsServerHandler {
    #[cfg(test)]
    pub fn new(
        sni_targets: FxHashMap<String, TlsServerTarget>,
        default_target: Option<TlsServerTarget>,
        tls_buffer_size: Option<usize>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::with_clock(
            sni_targets,
            default_target,
            tls_buffer_size,
            TlsRuntime {
                resolver,
                clock: Arc::default(),
                egress: crate::socket_util::EgressSockets::Standalone,
            },
        )
    }

    pub(crate) fn with_clock(
        sni_targets: FxHashMap<String, TlsServerTarget>,
        default_target: Option<TlsServerTarget>,
        tls_buffer_size: Option<usize>,
        runtime: TlsRuntime,
    ) -> Self {
        Self {
            runtime,
            has_passthrough: sni_targets.values().any(TlsServerTarget::is_passthrough),
            sni_targets,
            default_target,
            tls_buffer_size,
        }
    }
    fn named_target(&self, name: &str) -> Option<&TlsServerTarget> {
        if let Some(target) = self.sni_targets.get(name) {
            return Some(target);
        }
        if !self.has_passthrough {
            return None;
        }
        self.sni_targets
            .get(&name.to_ascii_lowercase())
            .filter(|target| target.is_passthrough())
    }

    async fn hello(&self, stream: &mut Stream) -> io::Result<ParsedClientHello> {
        let read = read_client_hello(stream);
        if self.has_passthrough {
            tokio::time::timeout(std::time::Duration::from_secs(5), read).await?
        } else {
            read.await
        }
    }

    fn target(&self, parsed_client_hello: &ParsedClientHello) -> io::Result<&TlsServerTarget> {
        let name = parsed_client_hello.requested_server_name.as_deref();
        let mut target = name
            .and_then(|name| self.named_target(name))
            .or(self.default_target.as_ref());
        // Case-insensitive ACME lookup must not change REALITY/ShadowTLS routing.
        if parsed_client_hello.acme_alpn
            && target.is_none_or(|target| matches!(target, TlsServerTarget::Tls { .. }))
        {
            target = name
                .and_then(|name| self.sni_targets.get(&name.to_ascii_lowercase()))
                .filter(|target| matches!(target, TlsServerTarget::Tls { .. }))
                .or(target);
        }
        target.ok_or_else(|| match name {
            Some(name) => {
                std::io::Error::other(format!("No default target for unknown SNI: {name}"))
            }
            None => std::io::Error::other("No default target for unspecified SNI"),
        })
    }
    async fn plain_tls(
        &self,
        server_stream: Stream,
        hello: ParsedClientHello,
        target: &TlsServerTarget,
    ) -> Setup {
        let TlsServerTarget::Tls {
            certificate_source,
            server_config,
            effective_selector,
            inner_protocol,
        } = target
        else {
            unreachable!()
        };
        if hello.acme_alpn {
            return challenge(server_stream, hello, certificate_source.as_deref()).await;
        }
        let config = server_snapshot(certificate_source.as_deref(), server_config);
        let tls = self
            .handshake(server_stream, hello, config, inner_protocol)
            .await?;
        self.forward(tls, inner_protocol, effective_selector).await
    }
    async fn forward(
        &self,
        tls: TlsStream,
        inner_protocol: &InnerProtocol,
        effective_selector: &Arc<ClientProxySelector>,
    ) -> Setup {
        let mut result = self.inner(tls, inner_protocol, effective_selector).await?;
        if !matches!(result, TcpServerSetupResult::Session(_)) {
            result.set_need_initial_flush(true);
        }
        Ok(result)
    }
    async fn handshake(
        &self,
        server_stream: Stream,
        parsed_client_hello: ParsedClientHello,
        config: Arc<rustls::ServerConfig>,
        inner_protocol: &InnerProtocol,
    ) -> io::Result<TlsStream> {
        let server_conn = self.connection(config, &parsed_client_hello.client_hello_frame)?;
        let mode = match inner_protocol {
            InnerProtocol::VisionVless(_) => TlsReadMode::PreserveRecords,
            _ => TlsReadMode::Stream,
        };
        let connection = TlsConnection::new(server_conn);
        CryptoTlsStream::handshake(
            server_stream,
            connection,
            mode,
            parsed_client_hello.client_reader.unparsed_data(),
        )
        .await
    }
    fn connection(
        &self,
        config: Arc<rustls::ServerConfig>,
        client_hello_frame: &[u8],
    ) -> io::Result<rustls::ServerConnection> {
        let mut server_conn = rustls::ServerConnection::new(config).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Failed to create server connection: {e}"),
            )
        })?;

        if let Some(size) = self.tls_buffer_size {
            server_conn.set_buffer_limit(Some(size));
        }

        // Feed the already-parsed ClientHello into rustls
        feed_rustls_server_connection(&mut server_conn, client_hello_frame)?;
        server_conn.process_new_packets().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to process ClientHello: {e}"),
            )
        })?;
        Ok(server_conn)
    }
    async fn inner(
        &self,
        tls_stream: TlsStream,
        inner_protocol: &InnerProtocol,
        effective_selector: &Arc<ClientProxySelector>,
    ) -> Setup {
        let selector = effective_selector.clone();
        match inner_protocol {
            InnerProtocol::Normal(handler) => {
                handler.setup_server_stream(Box::new(tls_stream)).await
            }
            InnerProtocol::VisionVless(config) => {
                self.runtime.vision(tls_stream, config, selector).await
            }
            InnerProtocol::Naive(config) => self.runtime.naive(tls_stream, config, selector).await,
        }
    }
}
fn server_snapshot(
    source: Option<&crate::certificates::Source>,
    config: &Arc<rustls::ServerConfig>,
) -> Arc<rustls::ServerConfig> {
    source.map_or_else(|| config.clone(), |source| source.snapshot(config))
}
impl TlsRuntime {
    async fn naive(
        &self,
        tls_stream: TlsStream,
        config: &NaiveConfig,
        selector: Arc<ClientProxySelector>,
    ) -> Setup {
        crate::naiveproxy::setup_naive_server_stream(
            tls_stream,
            config,
            selector,
            self.resolver.clone(),
            &config.resources,
        )
        .await
    }
    async fn vision(
        &self,
        tls_stream: TlsStream,
        vision_cfg: &VisionVlessConfig,
        selector: Arc<ClientProxySelector>,
    ) -> Setup {
        crate::vless::vless_server_handler::setup_tls_vision_with_egress(
            tls_stream,
            vision_cfg,
            selector,
            &self.resolver,
            &self.egress,
        )
        .await
    }
    async fn reality(
        &self,
        server_stream: Stream,
        target: &RealityServerTarget,
        parsed_client_hello: ParsedClientHello,
    ) -> Setup {
        setup_reality_server_stream_at(
            server_stream,
            target,
            parsed_client_hello,
            &self.resolver,
            &self.clock,
            &self.egress,
        )
        .await
    }
    async fn shadow(
        &self,
        stream: Stream,
        target: &ShadowTlsServerTarget,
        hello: ParsedClientHello,
    ) -> Setup {
        setup_shadowtls_server_stream(stream, target, hello, &self.resolver).await
    }
}

#[async_trait]
impl TcpServerHandler for TlsServerHandler {
    async fn setup_server_stream(&self, mut stream: Stream) -> Setup {
        let hello = self.hello(&mut stream).await?;
        match self.target(&hello)? {
            TlsServerTarget::Internal { handler, lifetime } => {
                handler.accept_internal(stream, hello, lifetime).await
            }
            TlsServerTarget::Passthrough(t) => passthrough(stream, hello, t).await,
            target => self.terminate(stream, hello, target).await,
        }
    }
}
impl TlsServerHandler {
    async fn accept_internal(
        &self,
        stream: Stream,
        hello: ParsedClientHello,
        lifetime: &tokio_util::sync::CancellationToken,
    ) -> Setup {
        use crate::tcp::tcp_handler::InternalSetup;
        let target = self.target(&hello)?;
        let handshake = Box::pin(self.terminate(stream, hello, target));
        let setup = tokio::select! {
            biased;
            _ = lifetime.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
            result = handshake => result?,
        };
        // Once admitted, the existing relay may drain with the retiring listener.
        if lifetime.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(TcpServerSetupResult::Internal(Box::new(InternalSetup {
            resolver: self.runtime.resolver.clone(),
            setup,
        })))
    }

    async fn terminate(
        &self,
        stream: Stream,
        hello: ParsedClientHello,
        target: &TlsServerTarget,
    ) -> Setup {
        match target {
            TlsServerTarget::Tls { .. } => self.plain_tls(stream, hello, target).await,
            TlsServerTarget::ShadowTls(t) => self.runtime.shadow(stream, t, hello).await,
            TlsServerTarget::Reality(t) => self.runtime.reality(stream, t, hello).await,
            _ => Err(io::Error::other("nested TLS passthrough")),
        }
    }
}

async fn passthrough(
    mut stream: Stream,
    hello: ParsedClientHello,
    target: &crate::http_router::Target,
) -> Setup {
    use tokio::io::AsyncWriteExt;
    let destination = stream.proxy_destination().or_else(|| stream.local_addr());
    let mut backend = target.connect(stream.peer_addr(), destination).await?;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        backend.write_all(&hello.client_hello_frame).await?;
        backend.write_all(hello.client_reader.unparsed_data()).await
    })
    .await??;
    Ok(TcpServerSetupResult::Session(Box::pin(async move {
        let tunnel = tokio::io::copy_bidirectional(&mut stream, &mut backend);
        if tunnel.await.is_err() {
            log::debug!("TLS passthrough connection ended with an error");
        }
    })))
}

fn challenge_connection(
    source: Option<&crate::certificates::Source>,
    hello: &ParsedClientHello,
) -> io::Result<rustls::ServerConnection> {
    let config = source
        .and_then(|source| source.challenge_config(hello.requested_server_name.as_deref()))
        .ok_or_else(|| io::Error::other("no pending TLS-ALPN-01 challenge for this SNI"))?;

    let mut connection = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    feed_rustls_server_connection(&mut connection, &hello.client_hello_frame)?;
    connection
        .process_new_packets()
        .map_err(std::io::Error::other)?;
    Ok(connection)
}
async fn challenge(
    server_stream: Stream,
    parsed_client_hello: ParsedClientHello,
    source: Option<&crate::certificates::Source>,
) -> Setup {
    let connection = challenge_connection(source, &parsed_client_hello)?;
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        CryptoTlsStream::handshake(
            server_stream,
            TlsConnection::new(connection),
            TlsReadMode::Stream,
            parsed_client_hello.client_reader.unparsed_data(),
        ),
    )
    .await??;
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::io::AsyncWriteExt::shutdown(&mut stream),
    )
    .await??;
    Ok(TcpServerSetupResult::Session(Box::pin(async {})))
}
#[cfg(test)]
mod tests;
