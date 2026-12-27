use std::sync::Arc;

use async_trait::async_trait;
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::inbound_access::{AccessSession, InboundAccess, authenticated_setup, vless_key};
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::session::SessionUdpIngress;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;

use super::encryption::ServerEncryption;
use super::vision_stream::{VisionStream, VisionWriteErrorPolicy};
use super::vision_transport::VisionTransport;
use super::vless_message_stream::VlessMessageStream;
use super::vless_util::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, XTLS_VISION_FLOW, parse_addons_from_reader,
    parse_remote_location_from_reader,
};

mod fallback;
mod plain;
mod vision;
use fallback::vless_fallback_to_dest;
use vision::VisionSetup;
type Header = std::io::Result<(Option<AccessSession>, [u8; 16])>;
pub struct VlessTcpServerHandler {
    egress: crate::socket_util::EgressSockets,
    resources: Arc<crate::resources::ResourceScope>,
    users: VlessUsers,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    resolver: Arc<dyn Resolver>,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    fallback: Option<NetLocation>,
    encryption: Option<Arc<ServerEncryption>>,
    vision: bool,
}

pub(crate) struct VlessRoutes {
    pub selector: Arc<ClientProxySelector>,
    pub fixed_udp: FixedUdpIngress,
    pub session_udp: SessionUdpIngress,
}

pub(crate) struct VlessSecurity {
    pub encryption: Option<Arc<ServerEncryption>>,
    pub vision: bool,
}

#[derive(Clone)]
pub(crate) enum VlessUsers {
    Static(Box<[u8]>),
    Managed(Arc<InboundAccess>),
}

impl std::fmt::Debug for VlessUsers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VlessUsers([redacted])")
    }
}

impl VlessUsers {
    pub(crate) fn for_runtime(
        user_id: Option<&str>,
        managed: bool,
        resources: &crate::resources::ResourceScope,
    ) -> std::io::Result<Self> {
        match (user_id, managed) {
            (Some(user_id), false) => Self::single(user_id),
            (None, true) => Ok(Self::Managed(resources.inbound_access().clone())),
            _ => Err(std::io::Error::other("invalid VLESS authentication policy")),
        }
    }

    fn single(user_id: &str) -> std::io::Result<Self> {
        parse_uuid(user_id).map(|id| Self::Static(id.into_boxed_slice()))
    }

    fn authenticate(&self, target_id: &[u8]) -> Result<Option<AccessSession>, ()> {
        match self {
            Self::Static(user_id) if user_id.ct_eq(target_id).unwrap_u8() == 1 => Ok(None),
            Self::Static(_) => Err(()),
            Self::Managed(access) => access.login(vless_key(target_id)).map(Some).ok_or(()),
        }
    }
    async fn header<S: AsyncStream>(
        &self,
        stream: &mut S,
        reader: &mut StreamReader,
        protocol: &str,
    ) -> std::io::Result<Header> {
        let client_version = reader.peek_u8(stream).await?;
        if client_version != 0 {
            debug!("{protocol} version mismatch: expected 0, got {client_version}");
            return Ok(Err(std::io::Error::other(format!(
                "invalid client protocol version, expected 0, got {client_version}"
            ))));
        }
        let header = reader.peek_slice(stream, 17).await?;
        let target_id = &header[1..17];
        let Ok(session) = self.authenticate(target_id) else {
            debug!("{protocol} UUID mismatch");
            return Ok(Err(std::io::Error::other("Unknown user id")));
        };
        let mut user_uuid = [0; 16];
        user_uuid.copy_from_slice(target_id);
        reader.consume(17);
        Ok(Ok((session, user_uuid)))
    }
}

impl std::fmt::Debug for VlessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessTcpServerHandler")
            .field("users", &self.users)
            .field("udp_enabled", &self.udp_enabled)
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl VlessTcpServerHandler {
    #[cfg(test)]
    pub(crate) fn new(
        user_id: &str,
        udp_enabled: bool,
        (proxy_selector, resolver): (Arc<ClientProxySelector>, Arc<dyn Resolver>),
        fallback: Option<NetLocation>,
        security: VlessSecurity,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        let routes = VlessRoutes {
            fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
            session_udp: SessionUdpIngress::new(proxy_selector.clone()),
            selector: proxy_selector,
        };
        Self::for_runtime(
            VlessUsers::single(user_id)?,
            udp_enabled,
            (routes, resolver),
            fallback,
            security,
            &crate::tcp::chain_builder::ClientTransportFactory::new(
                resources,
                crate::thread_util::WorkerCount::STANDALONE,
                &Arc::default(),
                &crate::socket_util::EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn for_runtime(
        users: VlessUsers,
        udp_enabled: bool,
        (routes, resolver): (VlessRoutes, Arc<dyn Resolver>),
        fallback: Option<NetLocation>,
        security: VlessSecurity,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        security.validate(fallback.as_ref())?;
        Ok(Self {
            resources: factory.resources().clone(),
            egress: factory.egress().clone(),
            users,
            udp_enabled,
            legacy_xudp_resolver: crate::xudp::legacy_resolver(
                udp_enabled,
                &routes.selector,
                factory,
            ),
            proxy_selector: routes.selector,
            fixed_udp: routes.fixed_udp,
            session_udp: routes.session_udp,
            resolver,
            fallback,
            encryption: security.encryption,
            vision: security.vision,
        })
    }
}
impl VlessSecurity {
    fn validate(&self, fallback: Option<&NetLocation>) -> std::io::Result<()> {
        let vision = self.vision;
        let encryption = &self.encryption;
        if (vision && encryption.is_none()) || (encryption.is_some() && fallback.is_some()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS Vision requires encryption; native encryption does not support fallback",
            ));
        }
        Ok(())
    }
}
fn require_udp(enabled: bool, reason: &'static str) -> std::io::Result<()> {
    if enabled {
        Ok(())
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::InvalidData, reason))
    }
}

const SERVER_RESPONSE_HEADER: &[u8] = &[
    0u8, // version
    0u8, // addons length
];

struct VlessFallback<'a> {
    address: &'a NetLocation,
    resolver: &'a Arc<dyn Resolver>,
    egress: &'a crate::socket_util::EgressSockets,
}

#[async_trait]
impl TcpServerHandler for VlessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Some(encryption) = &self.encryption {
            let stream = encryption.handshake(server_stream).await?;
            if self.vision {
                return self.native_vision().accept(stream, &self.users).await;
            }
            server_stream = Box::new(stream);
        }
        self.accept_plain(server_stream).await
    }
}
impl VlessTcpServerHandler {
    fn native_vision(&self) -> VisionSetup<'_> {
        VisionSetup {
            udp_enabled: self.udp_enabled,
            routes: VlessRoutes {
                selector: self.proxy_selector.clone(),
                fixed_udp: self.fixed_udp.clone(),
                session_udp: self.session_udp.clone(),
            },
            fallback: None,
            legacy_xudp_resolver: self.legacy_xudp_resolver.clone(),
            policy: VisionWriteErrorPolicy::AcknowledgeAccepted,
        }
    }
}

/// Sets up legacy Vision over a record-preserving TLS transport.
#[cfg(test)]
pub(crate) async fn setup_custom_tls_vision_vless_server_stream<S: VisionTransport + 'static>(
    tls_stream: S,
    user_id: &[u8],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    fallback: Option<NetLocation>,
) -> std::io::Result<TcpServerSetupResult> {
    let config = crate::tls_server_handler::VisionVlessConfig {
        users: VlessUsers::Static(user_id.into()),
        udp_enabled,
        fallback,
        fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
        session_udp: SessionUdpIngress::new(proxy_selector.clone()),
        legacy_xudp_resolver: (udp_enabled && !proxy_selector.fake_dns_enabled())
            .then(|| Arc::new(crate::resolver::NativeResolver::new()) as Arc<dyn Resolver>),
    };
    setup_tls_vision_with_egress(
        tls_stream,
        &config,
        proxy_selector,
        resolver,
        &crate::socket_util::EgressSockets::Standalone,
    )
    .await
}

pub(crate) async fn setup_tls_vision_with_egress<S>(
    tls_stream: S,
    config: &crate::tls_server_handler::VisionVlessConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    egress: &crate::socket_util::EgressSockets,
) -> std::io::Result<TcpServerSetupResult>
where
    S: VisionTransport + 'static,
{
    VisionSetup {
        udp_enabled: config.udp_enabled,
        routes: VlessRoutes {
            selector: proxy_selector,
            fixed_udp: config.fixed_udp.clone(),
            session_udp: config.session_udp.clone(),
        },
        fallback: config.fallback.as_ref().map(|address| VlessFallback {
            address,
            resolver,
            egress,
        }),
        legacy_xudp_resolver: config.legacy_xudp_resolver.clone(),
        policy: VisionWriteErrorPolicy::Legacy,
    }
    .accept(tls_stream, &config.users)
    .await
}

#[cfg(test)]
mod tests;
