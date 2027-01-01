use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::OnceLock;

use crate::inbound_access::proxy::ProxyAuth;
use crate::inbound_access::{AccessSession, authenticated_setup};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::SocksUdpMode;
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::routing::{ServerStream, run_udp_routing};
use crate::socks5_udp_relay::Socks5UdpRelayStream;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS, UotV1ServerStream, UotV2Stream};
use crate::util::write_all;

pub const VER_SOCKS5: u8 = 0x05;
pub const VER_AUTH: u8 = 0x01;

pub const METHOD_NONE: u8 = 0x00;
pub const METHOD_USERNAME: u8 = 0x02;
pub const METHOD_INVALID: u8 = 0xff;

pub const ADDR_TYPE_IPV4: u8 = 0x01;
pub const ADDR_TYPE_DOMAIN_NAME: u8 = 0x03;
pub const ADDR_TYPE_IPV6: u8 = 0x04;

pub const RESULT_SUCCESS: u8 = 0x0;
const RESULT_FAILURE: u8 = 0x01;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

// SOCKS5 reply codes
pub const REPLY_SUCCESS: u8 = 0x00;
pub const REPLY_GENERAL_FAILURE: u8 = 0x01;
pub const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;

/// A recognized negative response, preserving the SOCKS client's error kind and message.
#[derive(Debug)]
pub(crate) struct SocksRejection(String);

impl SocksRejection {
    pub(crate) fn error(kind: io::ErrorKind, message: impl Into<String>) -> io::Error {
        io::Error::new(kind, Self(message.into()))
    }

    pub(crate) fn from_reply(kind: io::ErrorKind, reply: u8, message: String) -> io::Error {
        if (1..=8).contains(&reply) {
            Self::error(kind, message)
        } else {
            io::Error::new(kind, message)
        }
    }
}

impl std::fmt::Display for SocksRejection {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}

impl std::error::Error for SocksRejection {}

#[derive(Clone, Debug)]
pub struct SocksRouting {
    egress: crate::socket_util::EgressSockets,
    tcp: crate::tcp::ingress::IngressCapability,
    fixed_udp: FixedUdpIngress,
    targeted_udp: TargetedUdpIngress,
    udp: Arc<ClientProxySelector>,
    resources: Arc<crate::resources::ResourceScope>,
    unix_udp_control: bool,
}
impl SocksRouting {
    pub(crate) fn new(
        selector: Arc<ClientProxySelector>,
        fixed_udp: FixedUdpIngress,
        targeted_udp: TargetedUdpIngress,
        resources: &Arc<crate::resources::ResourceScope>,
        egress: &crate::socket_util::EgressSockets,
    ) -> Self {
        Self {
            egress: egress.clone(),
            tcp: selector.clone().into(),
            fixed_udp,
            targeted_udp,
            udp: selector,
            resources: resources.clone(),
            unix_udp_control: false,
        }
    }
    pub(crate) fn with_unix_udp_control(mut self, enabled: bool) -> Self {
        self.unix_udp_control = enabled;
        self
    }

    fn udp_associate_addresses(
        &self,
        bind_ip: IpAddr,
        control_peer: Option<SocketAddr>,
    ) -> Option<(IpAddr, SocketAddr)> {
        match control_peer {
            Some(peer) if !peer.ip().to_canonical().is_unspecified() => Some((bind_ip, peer)),
            None if self.unix_udp_control => {
                // A filesystem control socket can only establish a local UDP relay.
                let loopback = Ipv4Addr::LOCALHOST;
                Some((loopback.into(), (loopback, 0).into()))
            }
            _ => None,
        }
    }

    pub(crate) fn resource_scope(&self) -> &Arc<crate::resources::ResourceScope> {
        &self.resources
    }
    pub(crate) fn tcp(&self) -> crate::tcp::ingress::IngressCapability {
        self.tcp.clone()
    }
}

#[derive(Debug)]
pub struct SocksTcpServerHandler {
    auth_info: Option<ProxyAuth>,
    /// Enable UDP functionality (UDP ASSOCIATE and UDP-over-TCP)
    udp_enabled: bool,
    /// IP address to bind UDP sockets on (same as TCP server)
    bind_ip: IpAddr,
    /// TCP ingress capability and separate UDP routing dependency.
    routing: SocksRouting,
    /// DNS resolver
    resolver: Arc<dyn Resolver>,
}

impl SocksTcpServerHandler {
    /// Create a new SOCKS5 server handler.
    ///
    /// # Arguments
    /// * `auth_info` - Optional username/password for authentication
    /// * `udp_bind_ip` - Relay bind address, or `None` when UDP is disabled
    /// * `proxy_selector` - Proxy selector for outbound connections
    /// * `resolver` - DNS resolver
    #[cfg(test)]
    pub fn new(
        auth_info: Option<(String, String)>,
        udp_bind_ip: Option<IpAddr>,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let targeted_udp = TargetedUdpIngress::new(proxy_selector.clone());
        let fixed_udp = FixedUdpIngress::new(proxy_selector.clone());
        let routing = SocksRouting::new(
            proxy_selector,
            fixed_udp,
            targeted_udp,
            resources,
            &crate::socket_util::EgressSockets::Standalone,
        );
        Self::for_runtime(
            ProxyAuth::fixture(auth_info),
            udp_bind_ip.is_some(),
            udp_bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
            routing,
            resolver,
        )
    }

    pub(crate) fn for_runtime(
        auth_info: Option<ProxyAuth>,
        udp_enabled: bool,
        bind_ip: IpAddr,
        routing: SocksRouting,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self {
            auth_info,
            udp_enabled,
            bind_ip,
            routing,
            resolver,
        }
    }
}

#[async_trait]
impl TcpServerHandler for SocksTcpServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let stream_reader = StreamReader::new_with_buffer_size(400);
        let udp_bind_ip = if self.udp_enabled {
            Some(self.bind_ip)
        } else {
            None
        };
        setup_socks_server_stream_inner(
            self.auth_info.as_ref(),
            udp_bind_ip,
            &self.routing,
            &self.resolver,
            server_stream,
            stream_reader,
        )
        .await
    }
}

mod client;
mod location;
mod server;
mod udp;

pub(crate) use client::validate_socks_client_credentials;
pub use location::{read_location, read_location_direct, write_location_to_vec};
pub use server::setup_socks_server_stream_inner;

/// Build a SOCKS5 error response.
fn build_error_response(reply_code: u8) -> Vec<u8> {
    vec![
        VER_SOCKS5,
        reply_code,
        0x00, // RSV
        ADDR_TYPE_IPV4,
        0,
        0,
        0,
        0, // 0.0.0.0
        0,
        0, // port 0
    ]
}
#[derive(Debug)]
pub struct SocksTcpClientHandler {
    method: u8,
    auth_request: Option<Vec<u8>>,
    udp_mode: SocksUdpMode,
}

#[cfg(test)]
mod tests;
