//! SocketConnectorImpl - Implementation of SocketConnector trait.
//!
//! Handles TCP and QUIC transports with bind_interface support.
//! Created from the socket-related fields of any ResolvedClientConfig.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Waker, ready};

use async_trait::async_trait;
use blazecore_domain::endpoint::{DirectIpFamily, Ipv4OptionPadding, TcpUserTimeout};
use futures::stream::{FuturesUnordered, StreamExt};
use log::{debug, error};
use quinn::Runtime;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::config::{
    ClientQuicConfig, GlobalLimits, ResolvedClientConfig, ResolvedClientProxyConfig, Transport,
    quic_client::Obfuscation,
};
use crate::quic_endpoint::QuicEndpoint;
use crate::quic_stream::QuicStream;
use crate::resolver::{Resolver, resolve_addresses};
use crate::resources::ResourceScope;
#[cfg(test)]
use crate::rustls_config_util::try_create_client_config;
use crate::rustls_config_util::{ClientTlsSettings, try_create_client_config_at};
use crate::socket_util::{EgressSockets, set_tcp_keepalive};
use crate::thread_util::WorkerCount;
use crate::xhttp::{connector as xhttp_connector, quic_profile};

use super::chain_builder::ClientTransportFactory;
use super::socket_connector::SocketConnector;

#[cfg(any(target_os = "linux", windows))]
#[cfg_attr(windows, path = "socket_connector_impl/udp_copy_windows.rs")]
mod udp_copy;
mod udp_ipv4_options;

mod candidates;
mod native_tcp;
pub use native_tcp::NativeTcp;
mod quic;
mod quic_config;
mod udp;
mod udp_options;
#[cfg(test)]
use candidates::{canonicalize_mapped_tcp_candidates, interleave_tcp_addresses};
pub(crate) use candidates::{connect_tcp_candidates, connect_tcp_candidates_bounded};
#[cfg(all(test, target_os = "linux"))]
use native_tcp::set_tcp_notsent_lowat;
#[cfg(test)]
use udp::same_udp_peer;
#[cfg(test)]
mod tests;
const MAX_QUIC_ENDPOINTS: usize = 32;
const TCP_FALLBACK_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
const TCP_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const NATIVE_QUIC_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_TCP_ATTEMPTS: usize = 2;

#[derive(Debug)]
enum TransportConfig {
    Tcp(TcpSocketOptions),
    Quic {
        sni_hostname: Option<String>,
        endpoints: QuicEndpoints,
        native: bool,
    },
}

#[derive(Debug)]
struct TcpSocketOptions {
    no_delay: bool,
    max_segment_size: Option<NonZeroU16>,
    receive_window_clamp: Option<NonZeroU16>,
    hop_limit: Option<NonZeroU8>,
    user_timeout: Option<TcpUserTimeout>,
    notsent_lowat: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Copy)]
struct QuicBuffers {
    memory_bytes: usize,
    socket_buffer: usize,
}

#[derive(Debug)]
enum QuicEndpoints {
    Shared {
        egress: EgressSockets,
        endpoints: Box<quic::SharedPool>,
        next_index: AtomicU8,
    },
    Hopping(Box<HoppingEndpoint>),
    ChromeInitial(Box<ChromeInitialEndpoint>),
}

fn shared_quic_endpoint_count(workers: WorkerCount, native: bool) -> usize {
    if native {
        1
    } else {
        workers.get().min(MAX_QUIC_ENDPOINTS)
    }
}

#[derive(Debug)]
struct ChromeInitialEndpoint {
    egress: EgressSockets,
    config: quinn::ClientConfig,
    memory_bytes: usize,
    socket_buffer: usize,
    resources: Arc<ResourceScope>,
}

#[derive(Debug)]
struct HoppingEndpoint {
    egress: EgressSockets,
    settings: crate::config::quic_client::HoppingConfig,
    obfs: Option<Obfuscation>,
    config: quinn::ClientConfig,
    memory_bytes: usize,
    socket_buffer: usize,
    resources: Arc<ResourceScope>,
}

/// Implementation of SocketConnector for TCP and QUIC transports.
///
/// Created from the socket-related fields of any ResolvedClientConfig:
/// - `bind_interface`
/// - `transport`
/// - `tcp_settings`
/// - `quic_settings`
#[derive(Debug)]
pub struct SocketConnectorImpl {
    target_strategy: crate::config::client::TargetStrategy,
    revision: crate::resources::NetworkRevision,
    egress: EgressSockets,
    bind_interface: Option<String>,
    transport: TransportConfig,
    direct_udp_options: DirectUdpOptions,
    direct_ip_family: Option<DirectIpFamily>,
}

impl SocketConnectorImpl {
    /// Create a SocketConnector from a ResolvedClientConfig's socket-related fields.
    ///
    /// # Arguments
    /// * `config` - The client config (socket fields are extracted)
    /// * `target_address` - The address this connector will connect to (used for QUIC SNI default).
    ///   Pass None for direct protocol (QUIC is not supported for direct).
    ///
    /// # Returns
    /// Returns any socket or QUIC endpoint initialization error.
    #[cfg(test)]
    pub fn from_config(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::from_config_with_limits(
            config,
            target_address,
            resources.limits(),
            &ClientTransportFactory::new(
                resources,
                WorkerCount::STANDALONE,
                &Arc::default(),
                &EgressSockets::Standalone,
            ),
        )
    }

    pub fn from_config_with_limits(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
        limits: crate::config::GlobalLimits,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        config.validate_quic_key_exchange(true)?;
        let bind_interface = config.bind_interface.clone().into_option();
        let transport =
            if !config.protocol.is_direct() && matches!(config.transport, Transport::Quic) {
                quic_config::configure(config, target_address, limits, factory)?
            } else {
                TransportConfig::Tcp(TcpSocketOptions::from_config(config))
            };
        Ok(Self {
            egress: factory.egress().clone(),
            target_strategy: config.target_strategy,
            revision: factory.resources().network_revision().clone(),
            bind_interface,
            transport,
            direct_udp_options: DirectUdpOptions::from_protocol(&config.protocol),
            direct_ip_family: config.protocol.direct_ip_family(),
        })
    }

    /// Create a simple TCP SocketConnector for direct connections.
    ///
    /// Used when only TCP is needed (no QUIC).
    #[cfg(test)]
    pub fn new_tcp(bind_interface: Option<String>, no_delay: bool) -> Self {
        Self {
            egress: EgressSockets::Standalone,
            bind_interface,
            transport: TransportConfig::Tcp(TcpSocketOptions {
                no_delay,
                max_segment_size: None,
                receive_window_clamp: None,
                hop_limit: None,
                user_timeout: None,
                notsent_lowat: None,
            }),
            direct_udp_options: DirectUdpOptions::default(),
            direct_ip_family: None,
            target_strategy: Default::default(),
            revision: Default::default(),
        }
    }
}
#[async_trait]
impl SocketConnector for SocketConnectorImpl {
    fn target_strategy(&self) -> crate::config::client::TargetStrategy {
        self.target_strategy
    }

    fn network_revision(&self) -> Option<&crate::resources::NetworkRevision> {
        Some(&self.revision)
    }

    fn direct_ip_family(&self) -> Option<DirectIpFamily> {
        self.direct_ip_family
    }

    async fn connect_quic(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<super::carrier_dialer::QuicCarrier> {
        self.connect_quic_candidates(resolver, address, async |carrier| Ok(carrier))
            .await
    }

    fn native_tcp<'a>(
        &'a self,
        resolver: &'a Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> Option<NativeTcp<'a>> {
        NativeTcp::new(self, resolver, target)
    }

    async fn connect_greeted(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        greeting: &dyn super::proxy_connector::Greeting,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if let TransportConfig::Tcp(options) = &self.transport {
            return self.greet_tcp(resolver, address, options, greeting).await;
        }
        let mut stream = self.connect(resolver, address).await?;
        greeting.exchange(&mut stream).await?;
        Ok(stream)
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        match &self.transport {
            TransportConfig::Tcp(options) => {
                let stream = self.connect_native_tcp(resolver, address, options).await?;
                Ok(Box::new(stream))
            }
            TransportConfig::Quic { .. } => {
                self.connect_quic_candidates(resolver, address, async |carrier| {
                    let (send, recv) = carrier
                        .connection
                        .open_bi()
                        .await
                        .map_err(std::io::Error::other)?;
                    Ok(Box::new(QuicStream::from(send, recv)) as Box<dyn AsyncStream>)
                })
                .await
            }
        }
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let socket = self
            .open_direct_udp(resolver, target, DirectUdpMode::Unrestricted)
            .await?;
        Ok(Box::new(socket))
    }

    async fn connect_udp_peer_only(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        deferred: bool,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let mode = if deferred {
            DirectUdpMode::DeferredPeerOnly
        } else {
            DirectUdpMode::PeerOnly
        };
        Ok(Box::new(
            self.open_direct_udp(resolver, target, mode).await?,
        ))
    }

    fn bind_interface(&self) -> Option<&str> {
        self.bind_interface.as_deref()
    }
}

#[derive(Clone, Copy)]
enum DirectUdpMode {
    Unrestricted,
    PeerOnly,
    DeferredPeerOnly,
}

#[derive(Clone, Copy, Debug, Default)]
struct DirectUdpOptions {
    fragmentation: UdpFragmentation,
    hop_limit: Option<NonZeroU8>,
    hop_limit_datagrams: Option<NonZeroU16>,
    ipv4_option_padding: Option<Ipv4OptionPadding>,
}

impl DirectUdpOptions {
    fn from_protocol(protocol: &ResolvedClientProxyConfig) -> Self {
        Self {
            fragmentation: UdpFragmentation::from_config(protocol),
            hop_limit: protocol.udp_hop_limit(),
            hop_limit_datagrams: protocol.udp_hop_limit_datagrams(),
            ipv4_option_padding: protocol.udp_ipv4_option_padding_bytes(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
enum UdpFragmentation {
    #[default]
    System,
    Prohibit,
    AllowIpv4,
}

struct LimitedUdpHop {
    original: u32,
    remaining: u16,
}

fn set_unicast_hop_limit(socket: socket2::SockRef<'_>, ipv6: bool, hops: u32) -> io::Result<()> {
    if ipv6 {
        socket.set_unicast_hops_v6(hops)
    } else {
        socket.set_ttl_v4(hops)
    }
}

enum UdpSocketState {
    Deferred {
        egress: EgressSockets,
        bind_interface: Option<String>,
        options: DirectUdpOptions,
        reader: Option<Waker>,
    },
    Open {
        socket: UdpSocket,
        hop: Option<LimitedUdpHop>,
    },
    Closed,
}

#[cfg(any(target_os = "linux", windows))]
enum UdpCopyOutcome {
    Accepted,
    #[cfg(windows)]
    SocketUnusable {
        accepted: bool,
        error: io::Error,
    },
}

/// A UDP socket wrapper with a fixed destination and optional source filtering.
struct UnconnectedUdpSocket {
    socket: UdpSocketState,
    destination: SocketAddr,
    peer_only: bool,
}
