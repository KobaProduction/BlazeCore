use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use log::{debug, error};
use tokio::task::JoinHandle;

use crate::client_proxy_selector::ClientProxySelector;
use crate::config::xhttp::{ResolvedXhttpServerConfig, XhttpQuicParams, XhttpVersion};
use crate::config::{
    BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig, ServerQuicConfig,
};
use crate::hysteria2_server::{Authentication, Hysteria2SessionConfig};
use crate::listener_tasks::{QuicBinding, QuicListener};
use crate::quic_stream::QuicStream;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::routing::udp_relay::routed_association_opener;
use crate::rustls_config_util::{ServerTlsIdentity, try_create_server_config_at};
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::ingress::IngressCapability;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::tcp::tcp_server_handler_factory::{HandlerServices, create_tcp_server_handler_shared};
#[cfg(test)]
use crate::thread_util::WorkerCount;
use crate::xhttp::XhttpServer;

use crate::tcp::ingress::native_quic::Routes;
use crate::tcp::tcp_server_handler_factory::ServerSecurity;
use ResolvedServerProxyConfig as Protocol;
use std::io;
mod generic;
mod h3;
#[cfg(test)]
mod tests;

type Handles = Vec<JoinHandle<()>>;
struct Bindings {
    addresses: Vec<SocketAddr>,
    count: usize,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    alpn: Vec<String>,
}
impl Bindings {
    fn listeners(self) -> impl Iterator<Item = QuicBinding> {
        let Self {
            addresses,
            count,
            crypto,
            ..
        } = self;
        addresses.into_iter().map(move |address| QuicBinding {
            address,
            count,
            config: quinn::ServerConfig::with_crypto(crypto.clone()),
        })
    }
    async fn start(
        self,
        mut bind: impl FnMut(QuicBinding) -> io::Result<Handles>,
    ) -> io::Result<Handles> {
        let mut handles = vec![];
        for binding in self.listeners() {
            let result = bind(binding);
            collect_started_listeners(&mut handles, result).await?;
        }
        Ok(handles)
    }
}

#[cfg(test)]
pub async fn start_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let security = crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::default());
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        security.clock(),
        &crate::socket_util::EgressSockets::Standalone,
    );
    start_quic_servers_for_workers(config, resolver, &factory, &security).await
}

pub(crate) async fn start_quic_servers_for_workers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let configured_name = config.name.clone();
    let (protocol, bindings, selector) = prepare(config, resolver.clone(), factory, security)?;
    QuicServices {
        selector: &Arc::new(selector),
        resolver: &resolver,
        factory,
        security,
        configured_name: configured_name.as_deref(),
    }
    .start(protocol, bindings)
    .await
}
fn prepare(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
    security: &ServerSecurity,
) -> io::Result<(Protocol, Bindings, ClientProxySelector)> {
    println!(
        "Starting {} QUIC server at {}",
        config.protocol, config.bind_location
    );
    let rules = config.rules.into_vec();
    assert!(!rules.is_empty());
    let addresses = quic_bind_addresses(config.bind_location, factory.egress())?;
    let settings = config
        .quic_settings
        .ok_or_else(|| io::Error::other("missing QUIC settings"))?;
    let bindings = bindings(addresses, settings, &config.protocol, security)?;
    let selector = route_selector(
        rules,
        resolver,
        factory,
        config.sniff,
        config.name.as_deref(),
    )?;
    Ok((config.protocol, bindings, selector))
}
fn route_selector(
    rules: Vec<crate::config::ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
    sniff: bool,
    _name: Option<&str>,
) -> io::Result<ClientProxySelector> {
    let selector =
        create_tcp_client_proxy_selector_for_workers(rules, resolver, factory)?.with_sniff(sniff);

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    let selector = selector.with_live_route(factory, _name);
    Ok(selector)
}
fn bindings(
    addresses: Vec<SocketAddr>,
    mut c: ServerQuicConfig,
    protocol: &Protocol,
    security: &ServerSecurity,
) -> io::Result<Bindings> {
    if let Protocol::TuicV5 {
        zero_rtt_handshake, ..
    } = protocol
    {
        c.key_exchange_groups
            .validate_zero_rtt(*zero_rtt_handshake)?;
    }
    let alpn = alpn(protocol, std::mem::take(&mut c.alpn_protocols));
    let mut config = tls(&mut c, &alpn, security)?;
    if !c.key_exchange_groups.requires_hybrid() {
        config.max_early_data_size = u32::MAX;
    }
    let crypto = crate::certificates::quic_config(Arc::new(config), c.certificate_binding)?;
    Ok(Bindings {
        addresses,
        count: c.num_endpoints,
        crypto,
        alpn,
    })
}
fn alpn(
    protocol: &Protocol,
    alpn_protocols: crate::option_util::NoneOrSome<String>,
) -> Vec<String> {
    if matches!(protocol, ResolvedServerProxyConfig::Xhttp(_)) && alpn_protocols.is_unspecified() {
        vec!["h3".to_owned()]
    } else {
        alpn_protocols.into_vec()
    }
}
fn tls(
    c: &mut ServerQuicConfig,
    alpn: &[String],
    security: &ServerSecurity,
) -> io::Result<rustls::ServerConfig> {
    let identity = ServerTlsIdentity {
        cert_bytes: c.cert.as_bytes(),
        key_bytes: c.key.as_bytes(),
        source: c.certificate_binding.as_ref(),
    };
    let ca_cert_bytes = std::mem::take(&mut c.client_ca_certs)
        .into_vec()
        .into_iter()
        .map(String::into_bytes)
        .collect();
    let settings = crate::rustls_config_util::ServerTlsSettings {
        ca_cert_bytes,
        alpn_protocols: alpn,
        client_fingerprints: &std::mem::take(&mut c.client_fingerprints).into_vec(),
        key_exchange_groups: &c.key_exchange_groups,
    };
    try_create_server_config_at(identity, settings, security.clock().time_provider())
}

fn quic_bind_addresses(
    location: BindLocation,
    egress: &crate::socket_util::EgressSockets,
) -> std::io::Result<Vec<SocketAddr>> {
    match location {
        BindLocation::Unspecified {} | BindLocation::Internal { .. } => {
            Err(std::io::Error::other("QUIC listener requires an address"))
        }
        BindLocation::Address(addresses) => {
            let mut bind_addresses = Vec::new();
            for address in addresses.into_vec() {
                bind_addresses.extend(address.to_socket_addrs_for(egress)?);
            }
            Ok(bind_addresses)
        }
        BindLocation::Path(_) => Err(std::io::Error::other(
            "Cannot listen on path, QUIC does not have unix domain socket support",
        )),
    }
}
struct QuicServices<'a> {
    selector: &'a Arc<ClientProxySelector>,
    resolver: &'a Arc<dyn Resolver>,
    factory: &'a ClientTransportFactory<'a>,
    security: &'a crate::tcp::tcp_server_handler_factory::ServerSecurity,
    configured_name: Option<&'a str>,
}
impl QuicServices<'_> {
    async fn start(self, protocol: Protocol, bindings: Bindings) -> io::Result<Handles> {
        match protocol {
            Protocol::Xhttp(config) => self.h3(*config, bindings),
            Protocol::Hysteria2 {
                password,
                managed_users,
                udp_enabled,
            } => {
                let password = password.as_deref();
                let authentication = Authentication::from_config(password, managed_users)?;
                let settings = Hysteria2SessionConfig {
                    authentication,
                    udp_enabled,
                };
                self.hysteria(bindings, settings).await
            }
            Protocol::TuicV5 { .. } => self.tuic(bindings, protocol).await,
            protocol => self.generic(bindings, protocol).await,
        }
    }
    fn routes(&self) -> Routes {
        let open_udp = routed_association_opener(
            self.selector.clone(),
            self.resolver.clone(),
            self.factory.resources(),
        );
        let tcp_ingress =
            IngressCapability::from(self.selector.clone()).bind_listener(self.resolver.clone());
        Routes {
            tcp_ingress,
            open_udp,
        }
    }
    async fn hysteria(
        self,
        bindings: Bindings,
        settings: Hysteria2SessionConfig,
    ) -> io::Result<Handles> {
        let routes = self.routes();
        bindings
            .start(|binding| {
                crate::hysteria2_server::start_hysteria2_server(
                    binding,
                    settings,
                    routes.clone(),
                    self.factory,
                )
            })
            .await
    }
    async fn tuic(self, bindings: Bindings, protocol: Protocol) -> io::Result<Handles> {
        let auth = crate::tuic_server::TuicAuthentication::from_config(protocol)?;
        let routes = self.routes();
        bindings
            .start(|binding| {
                crate::tuic_server::start_tuic_server(
                    binding,
                    auth.clone(),
                    routes.clone(),
                    self.factory,
                )
            })
            .await
    }
}
async fn collect_started_listeners(
    handles: &mut Vec<JoinHandle<()>>,
    result: std::io::Result<Vec<JoinHandle<()>>>,
) -> std::io::Result<()> {
    match result {
        Ok(started) => {
            handles.extend(started);
            Ok(())
        }
        Err(error) => {
            for handle in handles.iter() {
                handle.abort();
            }
            for handle in handles.drain(..) {
                let _ = handle.await;
            }
            Err(error)
        }
    }
}
