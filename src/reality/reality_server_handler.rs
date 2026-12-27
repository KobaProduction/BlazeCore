use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_chain::ClientProxyChain;
use crate::client_proxy_selector::ClientProxySelector;
use crate::crypto::tls_deframer::TlsDeframer;
use crate::crypto::{CryptoTlsStream, TlsReadMode};
use crate::prepend_stream::PrependStream;
use crate::resolver::Resolver;
use crate::shadow_tls::{ParsedClientHello, parse_server_hello};
use crate::tcp::tcp_handler::TcpServerSetupResult;
use crate::tls_server_handler::InnerProtocol;
use crate::util::{allocate_vec, write_all};

use super::RealityServerConfig;
use super::reality_hello::validate_server_key_share;

mod fallback;
mod flight;
use super::reality_server::AuthenticatedClientHello;
use crate::clock::RuntimeClock;
use crate::crypto::TlsConnection;
use fallback::start_forward_to_dest;
use flight::{TargetFlight, read_target_flight};
use std::io;
type Stream = Box<dyn AsyncStream>;
struct Setup<'a> {
    target: &'a RealityServerTarget,
    resolver: &'a Arc<dyn Resolver>,
    clock: &'a Arc<RuntimeClock>,
    egress: &'a crate::socket_util::EgressSockets,
}
#[derive(Debug)]
pub struct RealityServerTarget {
    pub mldsa65_key: Option<Arc<aws_lc_rs::signature::PqdsaKeyPair>>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub dest: NetLocation,
    pub max_time_diff: Option<u64>, // in milliseconds
    pub min_client_version: Option<[u8; 3]>,
    pub max_client_version: Option<[u8; 3]>,
    pub cipher_suites: Vec<super::CipherSuite>,
    /// The effective proxy selector for this REALITY target.
    /// For Vision mode, this is passed to the VLESS setup function.
    /// Inner handler already has this selector from construction.
    pub effective_selector: Arc<ClientProxySelector>,
    /// What to do after Reality termination - normal handler, Vision VLESS, or Naive
    pub inner_protocol: InnerProtocol,
    /// Client chain for connecting to dest server (for fallback connections).
    pub dest_client_chain: ClientProxyChain,
}

/// Set up REALITY server stream with real-time mirroring for anti-probing.
///
/// Connect to dest IMMEDIATELY before auth processing, making timing
/// indistinguishable from a real reverse proxy. This defeats active probing.
///
/// Flow:
/// - Connect to dest immediately
/// - Forward ClientHello immediately (starts dest's handshake)
/// - Validate auth (fast, ~1ms, while dest is processing)
/// - Read dest's response (it's been processing in parallel)
/// - Branch based on auth:
///   - Auth failed: forward dest's response, continue bidirectional copy
///   - Auth succeeded: build REALITY response matching dest's structure
#[inline]
#[cfg(test)]
pub async fn setup_reality_server_stream(
    server_stream: Box<dyn AsyncStream>,
    target: &RealityServerTarget,
    parsed_client_hello: ParsedClientHello,
    resolver: &Arc<dyn Resolver>,
) -> std::io::Result<TcpServerSetupResult> {
    setup_reality_server_stream_at(
        server_stream,
        target,
        parsed_client_hello,
        resolver,
        &Arc::new(crate::clock::RuntimeClock::default()),
        &crate::socket_util::EgressSockets::Standalone,
    )
    .await
}

#[inline]
pub(crate) async fn setup_reality_server_stream_at(
    server_stream: Box<dyn AsyncStream>,
    target: &RealityServerTarget,
    parsed_client_hello: ParsedClientHello,
    resolver: &Arc<dyn Resolver>,
    clock: &Arc<RuntimeClock>,
    egress: &crate::socket_util::EgressSockets,
) -> std::io::Result<TcpServerSetupResult> {
    let client_pending = Bytes::copy_from_slice(parsed_client_hello.client_reader.unparsed_data());
    let setup = Setup {
        target,
        resolver,
        clock,
        egress,
    };
    let mut dest = setup
        .connect(&parsed_client_hello.client_hello_frame)
        .await?;
    let (flight, connection) = setup.negotiate(&parsed_client_hello, &mut dest).await?;
    let Some(connection) = connection else {
        return Ok(flight.forward(server_stream, dest, client_pending));
    };
    drop(dest);
    setup
        .finish(server_stream, connection, &client_pending)
        .await
}

impl TargetFlight {
    fn forward(
        self,
        server_stream: Stream,
        dest: Stream,
        client_pending: Bytes,
    ) -> TcpServerSetupResult {
        start_forward_to_dest(
            server_stream,
            dest,
            self.records,
            self.remaining,
            client_pending,
        )
    }
}
impl Setup<'_> {
    async fn connect(&self, client_hello_frame: &[u8]) -> io::Result<Stream> {
        log::debug!(
            "REALITY ClientHello frame length: {}",
            client_hello_frame.len()
        );
        // Connect to dest before auth processing to minimize timing differences
        let mut dest_stream = self.open().await?;
        let target = self.target;
        log::debug!(
            "REALITY: Connected to dest {}, forwarding ClientHello ({} bytes)",
            target.dest,
            client_hello_frame.len()
        );

        write_all(&mut dest_stream, client_hello_frame).await?;
        dest_stream.flush().await?;
        Ok(dest_stream)
    }
    async fn open(&self) -> io::Result<Stream> {
        let target = self.target;
        let setup = target
            .dest_client_chain
            .connect_tcp(target.dest.clone().into(), self.resolver)
            .await
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    format!("REALITY: Failed to connect to dest {}: {}", target.dest, e),
                )
            })?;

        debug_assert!(
            setup.early_data.is_none(),
            "unexpected early_data from dest connection"
        );
        Ok(setup.client_stream)
    }
    fn config(&self) -> RealityServerConfig {
        let target = self.target;
        RealityServerConfig {
            mldsa65_key: target.mldsa65_key.clone(),
            private_key: target.private_key,
            short_ids: target.short_ids.clone(),
            dest: target.dest.clone(),
            max_time_diff: target.max_time_diff,
            min_client_version: target.min_client_version,
            max_client_version: target.max_client_version,
            cipher_suites: target.cipher_suites.clone(),
        }
    }
    async fn negotiate(
        &self,
        parsed: &ParsedClientHello,
        dest: &mut Stream,
    ) -> io::Result<(TargetFlight, Option<TlsConnection>)> {
        if !parsed.supports_tls13 {
            log::warn!("REALITY: Client does not support TLS 1.3, falling back to dest");
            return Ok((TargetFlight::passthrough(), None));
        }
        let auth = self
            .config()
            .authenticate_client_hello_at(&parsed.client_hello_record, self.clock);
        let flight = read_target_flight(&mut **dest, &self.target.dest, auth.is_ok()).await?;
        if !flight.usable {
            return Ok((flight, None));
        }
        let connection = self.terminate(auth, &flight.records)?;
        Ok((flight, connection))
    }
    fn terminate(
        &self,
        auth: io::Result<AuthenticatedClientHello>,
        records: &[Bytes],
    ) -> io::Result<Option<TlsConnection>> {
        // Delay authentication rejection until target collection so probes follow the same read path.
        match auth {
            Ok(hello) => {
                log::debug!("REALITY: Auth succeeded, building response matching dest structure");
                forward_unsupported(hello.into_connection_at(records, self.clock))
            }
            Err(e) if rejection(e.kind()) => {
                log::warn!(
                    "REALITY: Auth failed ({}), forwarding to dest transparently",
                    e
                );
                Ok(None)
            }
            Err(e) => {
                log::error!("REALITY: Unexpected error during auth: {}", e);
                Err(e)
            }
        }
    }
    async fn finish(
        &self,
        server_stream: Stream,
        connection: TlsConnection,
        client_pending: &[u8],
    ) -> io::Result<TcpServerSetupResult> {
        let target = self.target;
        let mode = match target.inner_protocol {
            InnerProtocol::VisionVless(_) => TlsReadMode::PreserveRecords,
            _ => TlsReadMode::Stream,
        };
        let tls_stream =
            CryptoTlsStream::handshake(server_stream, connection, mode, client_pending).await?;
        log::debug!(
            "REALITY: TLS 1.3 handshake completed successfully, negotiated_group={:?}",
            tls_stream.negotiated_group()
        );
        let mut setup_result = self.dispatch(tls_stream).await?;
        setup_result.set_need_initial_flush(true);
        Ok(setup_result)
    }
    async fn dispatch(
        &self,
        tls_stream: CryptoTlsStream<Stream>,
    ) -> io::Result<TcpServerSetupResult> {
        let target = self.target;
        let resolver = self.resolver;
        match &target.inner_protocol {
            InnerProtocol::Normal(handler) => {
                handler.setup_server_stream(Box::new(tls_stream)).await
            }
            InnerProtocol::VisionVless(config) => self.vision(tls_stream, config).await,
            InnerProtocol::Naive(naive_cfg) => {
                crate::naiveproxy::setup_naive_server_stream(
                    tls_stream,
                    naive_cfg,
                    target.effective_selector.clone(),
                    resolver.clone(),
                    &naive_cfg.resources,
                )
                .await
            }
        }
    }

    async fn vision(
        &self,
        tls_stream: CryptoTlsStream<Stream>,
        vision_cfg: &crate::tls_server_handler::VisionVlessConfig,
    ) -> io::Result<TcpServerSetupResult> {
        crate::vless::vless_server_handler::setup_tls_vision_with_egress(
            tls_stream,
            vision_cfg,
            self.target.effective_selector.clone(),
            self.resolver,
            self.egress,
        )
        .await
    }
}
fn rejection(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

fn forward_unsupported<T>(response: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match response {
        Ok(connection) => Ok(Some(connection)),
        // Only explicitly classified target incompatibilities permit fallback.
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            log::warn!("REALITY: Cannot synthesize target handshake ({e}), forwarding");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[path = "tests/reality_server_handler.rs"]
mod tests;
