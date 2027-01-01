//! Factory functions for creating TCP server handlers from config.

use std::net::IpAddr;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::anytls::{AnyTlsServerHandler, PaddingFactory};
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::{ResolvedClientConfig, ResolvedClientHop};
use crate::config::{
    ResolvedRealityServerConfig, ResolvedRuleConfig, ResolvedServerProxyConfig,
    ResolvedShadowTlsServerConfig, ResolvedShadowTlsServerHandshakeConfig, ResolvedTlsServerConfig,
    ResolvedWebsocketServerConfig, ShadowsocksConfig,
};
use crate::http_handler::HttpTcpServerHandler;
use crate::mixed_handler::MixedTcpServerHandler;
use crate::naiveproxy::{NaiveUsers, UserLookup};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::port_forward_handler::PortForwardServerHandler;
use crate::reality::RealityServerTarget;
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::session::SessionUdpIngress;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::shadow_tls::{ShadowTlsServerTarget, ShadowTlsServerTargetHandshake};
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::snell::snell_handler::SnellServerHandler;
use crate::socket_util::EgressSockets;
use crate::socks_handler::{SocksRouting, SocksTcpServerHandler};
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::thread_util::WorkerCount;
use crate::tls_server_handler::NaiveConfig;
use crate::tls_server_handler::{
    InnerProtocol, TlsServerHandler, TlsServerTarget, VisionVlessConfig,
};
use crate::trojan_handler::TrojanTcpHandler;
use crate::vless::vless_server_handler::{VlessRoutes, VlessTcpServerHandler};
use crate::vmess::{VmessRoutes, VmessTcpServerHandler};
use crate::websocket::{WebsocketServerTarget, WebsocketTcpServerHandler};

use super::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers;

use crate::config::ResolvedServerProxyConfig as Protocol;
use std::io;
mod internal;
mod protocols;
mod targets;
#[cfg(test)]
mod tests;

type Handler = Box<dyn TcpServerHandler>;
#[derive(Clone, Copy)]
struct Routing<'a> {
    selector: &'a Arc<ClientProxySelector>,
    resolver: &'a Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
}
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}
/// Authentication time and replay memory shared by every listener of one runtime.
#[derive(Clone)]
pub(crate) struct ServerSecurity {
    clock: Arc<crate::clock::RuntimeClock>,
    vmess: Arc<crate::vmess::Replay>,
}

impl ServerSecurity {
    pub(crate) fn new(clock: Arc<crate::clock::RuntimeClock>) -> Self {
        Self {
            vmess: Arc::new(crate::vmess::Replay::new(clock.clone())),
            clock,
        }
    }

    pub(crate) fn clock(&self) -> &Arc<crate::clock::RuntimeClock> {
        &self.clock
    }
}

pub(crate) struct HandlerServices {
    pub(super) lifetime: tokio_util::sync::CancellationToken,
    pub(super) pending: Arc<super::loopback::Pending>,
    security: ServerSecurity,
    resources: Arc<crate::resources::ResourceScope>,
    managed_access: Result<Option<Arc<crate::inbound_access::InboundAccess>>, Arc<std::io::Error>>,
    workers: WorkerCount,
    egress: EgressSockets,
    unix_udp_control: bool,
    internal: FxHashMap<String, internal::Service>,
    xhttp: std::collections::HashMap<Vec<String>, crate::xhttp::XhttpServer>,
    vless: std::collections::HashMap<Vec<String>, Arc<crate::vless::encryption::ServerEncryption>>,
}

impl HandlerServices {
    #[cfg(test)]
    pub(crate) fn new(resources: &Arc<crate::resources::ResourceScope>) -> Self {
        let security = ServerSecurity::new(Arc::default());
        let factory = ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            security.clock(),
            &EgressSockets::Standalone,
        );
        Self::for_workers(&factory, &security)
    }

    pub(crate) fn for_workers(
        factory: &ClientTransportFactory<'_>,
        security: &ServerSecurity,
    ) -> Self {
        Self {
            lifetime: Default::default(),
            pending: Default::default(),
            security: security.clone(),
            resources: factory.resources().clone(),
            managed_access: Ok(None),
            workers: factory.workers(),
            egress: factory.egress().clone(),
            unix_udp_control: false,
            internal: Default::default(),
            xhttp: Default::default(),
            vless: Default::default(),
        }
    }

    pub(crate) fn for_listener(
        factory: &ClientTransportFactory<'_>,
        security: &ServerSecurity,
        configured_name: Option<&str>,
    ) -> Self {
        let mut services = Self::for_workers(factory, security);
        // Resolve the access partition only for managed credentials.
        services.managed_access = factory
            .managed_access_for(configured_name)
            .map_err(Arc::new);
        services
    }

    fn managed_access(&self) -> std::io::Result<Arc<crate::inbound_access::InboundAccess>> {
        match &self.managed_access {
            Ok(Some(access)) => Ok(Arc::clone(access)),
            Ok(None) => Ok(Arc::clone(self.resources.inbound_access())),
            Err(error) => Err(std::io::Error::new(error.kind(), Arc::clone(error))),
        }
    }

    #[cfg(unix)]
    pub(crate) fn with_unix_udp_control(mut self) -> Self {
        self.unix_udp_control = true;
        self
    }

    fn socks_routing(&self, selector: &Arc<ClientProxySelector>) -> SocksRouting {
        SocksRouting::new(
            selector.clone(),
            FixedUdpIngress::new(selector.clone()),
            TargetedUdpIngress::new(selector.clone()),
            &self.resources,
            &self.egress,
        )
        .with_unix_udp_control(self.unix_udp_control)
    }
}

impl HandlerServices {
    pub(crate) fn resources(&self) -> &Arc<crate::resources::ResourceScope> {
        &self.resources
    }

    fn http_router(&self, mut config: crate::http_router::HttpConfig) -> io::Result<Handler> {
        for target in config.targets_mut() {
            self.bind_http(target)?;
        }
        let router = crate::http_router::HttpRouter::new(config, self.resources.clone())?;
        Ok(Box::new(router))
    }

    fn nested_xhttp(&self) -> Self {
        let mut nested = Self::for_workers(&self.transport(), &self.security);
        nested.managed_access = self.managed_access.clone();
        nested.unix_udp_control = self.unix_udp_control;
        nested
    }

    fn transport(&self) -> ClientTransportFactory<'_> {
        ClientTransportFactory::new(
            &self.resources,
            self.workers,
            self.security.clock(),
            &self.egress,
        )
    }
}

struct ServiceScope<'a> {
    services: &'a mut HandlerServices,
    path: Vec<String>,
}

impl ServiceScope<'_> {
    fn child(&mut self, key: String) -> ServiceScope<'_> {
        let mut path = self.path.clone();
        path.push(key);
        ServiceScope {
            services: self.services,
            path,
        }
    }
}

impl HandlerServices {
    fn proxy_auth(
        &self,
        config: crate::config::server::ProxyAuthConfig,
        namespace: &'static str,
    ) -> io::Result<Option<crate::inbound_access::proxy::ProxyAuth>> {
        crate::inbound_access::proxy::ProxyAuth::build(config, namespace, &self.lifetime, || {
            self.managed_access()
        })
    }
}

fn create_override_selector(
    override_rules: NoneOrSome<ResolvedRuleConfig>,
    parent: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    services: &HandlerServices,
) -> std::io::Result<Arc<ClientProxySelector>> {
    let rules = override_rules.into_vec();
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    let route = parent
        .live_route
        .as_ref()
        .and_then(|route| route.for_override(&rules));
    let selector = services.selector(rules, parent, resolver)?;
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    let selector = {
        let mut nested = selector;
        nested.live_route = route;
        nested
    };
    Ok(Arc::new(selector))
}
impl HandlerServices {
    fn selector(
        &self,
        rules: Vec<ResolvedRuleConfig>,
        parent: &Arc<ClientProxySelector>,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<ClientProxySelector> {
        create_tcp_client_proxy_selector_for_workers(rules, resolver.clone(), &self.transport())?
            .inherit_inbound_policy(parent)
    }
}
/// Create a TCP server handler from config.
///
/// # Arguments
/// * `server_proxy_config` - The protocol configuration
/// * `client_proxy_selector` - Selector for outbound proxy routing
/// * `resolver` - DNS resolver
/// * `bind_ip` - Optional bind IP for handlers that need it (e.g., Socks5 UDP, Mixed)
///
/// The `bind_ip` is required for:
/// - `Socks` with `udp_enabled: true` (for UDP ASSOCIATE)
/// - `Mixed` with `udp_enabled: true` (for UDP ASSOCIATE)
#[cfg(test)]
pub fn create_tcp_server_handler(
    server_proxy_config: ResolvedServerProxyConfig,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Box<dyn TcpServerHandler>> {
    create_tcp_server_handler_shared(
        server_proxy_config,
        client_proxy_selector,
        resolver,
        bind_ip,
        &mut HandlerServices::new(resources),
    )
}

pub(crate) fn create_tcp_server_handler_shared(
    config: ResolvedServerProxyConfig,
    selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    bind_ip: Option<IpAddr>,
    services: &mut HandlerServices,
) -> std::io::Result<Box<dyn TcpServerHandler>> {
    let routes = Routing {
        selector,
        resolver,
        bind_ip,
    };
    routes.build(
        config,
        &mut ServiceScope {
            services,
            path: Vec::new(),
        },
    )
}

impl Routing<'_> {
    fn build(self, protocol: Protocol, scope: &mut ServiceScope<'_>) -> io::Result<Handler> {
        use Protocol::*;
        match protocol {
            SudokuMask(config) => {
                let prepared = config.prepare()?;
                let inner = self.build(*config.protocol, &mut scope.child("sudoku_mask".into()))?;
                Ok(Box::new(crate::sudoku_mask::handler::ServerHandler {
                    config: prepared,
                    inner,
                }))
            }
            Xhttp(config) => self.xhttp(*config, scope),
            HttpRouter(config) => scope.services.http_router(*config),
            Tls { .. } => Ok(Box::new(self.tls(protocol, scope)?)),
            Websocket { targets } => self.websocket(*targets, scope),
            protocol => self.protocols(protocol, scope),
        }
    }
    fn xhttp(
        self,
        config: crate::config::resolved::ResolvedXhttpServerConfig,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<Handler> {
        if let Some(service) = scope.services.xhttp.get(&scope.path) {
            return Ok(Box::new(service.clone()));
        }
        let services = &mut *scope.services;
        let service = crate::xhttp::XhttpServer::new(
            config,
            self.selector,
            self.resolver,
            None,
            services.nested_xhttp(),
        )?;
        services.xhttp.insert(scope.path.clone(), service.clone());
        Ok(Box::new(service))
    }
    fn effective(
        self,
        rules: NoneOrSome<ResolvedRuleConfig>,
        services: &HandlerServices,
    ) -> io::Result<Arc<ClientProxySelector>> {
        if rules.is_empty() {
            Ok(self.selector.clone())
        } else {
            create_override_selector(rules, self.selector, self.resolver, services)
        }
    }
    fn nested<'a>(&'a self, selector: &'a Arc<ClientProxySelector>) -> Routing<'a> {
        Routing {
            selector,
            resolver: self.resolver,
            bind_ip: self.bind_ip,
        }
    }
}
