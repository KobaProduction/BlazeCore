//! Builder functions for creating ClientProxyChain from config.

use std::sync::Arc;

use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::clock::RuntimeClock;
use crate::config::{GlobalLimits, ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::rustls_config_util::ClientTls;
use crate::socket_util::EgressSockets;
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::proxy_connector_impl::create_proxy_connector_for_workers;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp::socket_connector_impl::SocketConnectorImpl;
use crate::thread_util::WorkerCount;
use blazecore_domain::graph::{Layout, PathCapabilities};

/// Builds socket-backed chains for one configured runtime.
pub(crate) struct ClientTransportFactory<'a> {
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) routes: Option<crate::routing::live::Table>,
    resources: &'a Arc<ResourceScope>,
    managed_inbounds: Option<&'a crate::inbound_access::ScopedInboundAccess>,
    workers: WorkerCount,
    client_tls: ClientTls<'a>,
    egress: &'a EgressSockets,
}

impl<'a> ClientTransportFactory<'a> {
    pub(crate) fn new(
        resources: &'a Arc<ResourceScope>,
        workers: WorkerCount,
        clock: &'a Arc<RuntimeClock>,
        egress: &'a EgressSockets,
    ) -> Self {
        Self::with_client_tls(resources, workers, ClientTls::new(clock, None), egress)
    }

    pub(crate) fn with_client_tls(
        resources: &'a Arc<ResourceScope>,
        workers: WorkerCount,
        client_tls: ClientTls<'a>,
        egress: &'a EgressSockets,
    ) -> Self {
        Self {
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            routes: None,
            resources,
            managed_inbounds: None,
            workers,
            client_tls,
            egress,
        }
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) fn with_routes(mut self, routes: crate::routing::live::Table) -> Self {
        self.routes = Some(routes);
        self
    }

    pub(crate) fn resources(&self) -> &'a Arc<ResourceScope> {
        self.resources
    }

    pub(crate) fn with_managed_inbounds(
        mut self,
        catalog: Option<&'a crate::inbound_access::ScopedInboundAccess>,
    ) -> Self {
        self.managed_inbounds = catalog;
        self
    }

    pub(crate) fn managed_access_for(
        &self,
        tag: Option<&str>,
    ) -> std::io::Result<Option<Arc<crate::inbound_access::InboundAccess>>> {
        let Some(catalog) = self.managed_inbounds else {
            return Ok(None);
        };
        tag.and_then(|name| catalog.get(name))
            .cloned()
            .map(Some)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unbound tagged managed inbound",
                )
            })
    }

    pub(crate) fn workers(&self) -> WorkerCount {
        self.workers
    }

    pub(crate) fn clock(&self) -> &'a Arc<RuntimeClock> {
        self.client_tls.clock()
    }

    pub(crate) fn client_tls(&self) -> ClientTls<'a> {
        self.client_tls
    }

    pub(crate) fn egress(&self) -> &'a EgressSockets {
        self.egress
    }

    pub(crate) fn build_chain(
        &self,
        hops: OneOrSome<ResolvedClientHop>,
        resolver: Arc<dyn Resolver>,
        limits: GlobalLimits,
    ) -> std::io::Result<ClientProxyChain> {
        build_client_proxy_chain_with_limits(hops, resolver, limits, self)
    }

    pub(crate) fn build_group(
        &self,
        chains: NoneOrSome<ResolvedClientChain>,
        resolver: Arc<dyn Resolver>,
        limits: GlobalLimits,
    ) -> std::io::Result<ClientChainGroup> {
        build_client_chain_group_with_limits(chains, resolver, limits, self)
    }

    pub(crate) fn build_direct_group(&self, resolver: Arc<dyn Resolver>) -> ClientChainGroup {
        self.build_group(NoneOrSome::None, resolver, self.resources.limits())
            .expect("Failed to create direct client chain group")
    }
}

/// Build a ClientProxyChain from a client_chain configuration.
///
/// Creates InitialHopEntry (socket + optional proxy paired) from hop 0.
/// Creates ProxyConnectors for subsequent hops (1+).
/// `protocol: direct` at hop 0 creates InitialHopEntry::Direct.
#[cfg(test)]
pub fn build_client_proxy_chain(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientProxyChain {
    try_build_client_proxy_chain(client_chain, resolver, resources)
        .expect("Failed to create client chain")
}

#[cfg(test)]
pub fn try_build_client_proxy_chain(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxyChain> {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_chain(client_chain, resolver, resources.limits())
}

pub(crate) fn build_client_proxy_chain_with_limits(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientProxyChain> {
    if client_chain
        .iter()
        .any(|hop| matches!(hop, ResolvedClientHop::Choice(_)))
    {
        return ClientProxyChain::composed(client_chain, resolver, limits, factory);
    }
    let hops = flat_hops(client_chain)?;
    build_flat(hops, resolver, limits, factory)
}
fn build_flat(
    hops: Vec<ResolvedClientConfig>,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientProxyChain> {
    let layout = preflight(&hops)?;
    let initial = build_initial_hop(
        &hops[0],
        find_first_proxy_address(&hops),
        resolver.clone(),
        limits,
        factory,
    )?;
    let origins = hops.iter().map(|client| client.control.clone()).collect();
    let udp = datagram_support(&hops);
    let subsequent = connectors(hops, resolver, factory)?;
    let capabilities = capabilities(layout, &udp)?;
    Ok(ClientProxyChain::fixed_with_capabilities(
        initial,
        subsequent,
        origins,
        capabilities,
    ))
}

fn datagram_support(
    hops: &[ResolvedClientConfig],
) -> Vec<blazecore_domain::graph::DatagramSupport> {
    hops.iter()
        .map(|client| client.protocol.datagram_support())
        .collect()
}
fn flat_hops(
    client_chain: OneOrSome<ResolvedClientHop>,
) -> std::io::Result<Vec<ResolvedClientConfig>> {
    let hops: Vec<ResolvedClientConfig> = client_chain
        .into_vec()
        .into_iter()
        .map(|hop| match hop {
            ResolvedClientHop::Single(client) => client,
            ResolvedClientHop::Choice(_) => unreachable!("composition handled above"),
        })
        .collect();

    if hops.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Client chain must have at least one hop",
        ));
    }
    Ok(hops)
}
fn preflight(hops: &[ResolvedClientConfig]) -> std::io::Result<Layout> {
    for (index, config) in hops.iter().enumerate() {
        validate_client(config, index == 0)?;
    }
    fixed_layout(hops)
}
fn connectors(
    hops: Vec<ResolvedClientConfig>,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Vec<Box<dyn ProxyConnector>>> {
    let mut subsequent_hops = Vec::new();
    for config in hops.into_iter().skip(1) {
        let proxy = create_proxy_connector_for_workers(config, resolver.clone(), factory)?
            .ok_or_else(|| std::io::Error::other("Missing proxy connector for subsequent hop"))?;
        subsequent_hops.push(proxy);
    }
    Ok(subsequent_hops)
}

fn capabilities(
    layout: Layout,
    udp: &[blazecore_domain::graph::DatagramSupport],
) -> std::io::Result<PathCapabilities> {
    let graph = layout
        .finalize(udp)
        .map_err(|_| std::io::Error::other("incomplete fixed route capabilities"))?;
    Ok(PathCapabilities {
        hops: graph.root().num_hops(),
        udp: graph.root().supports_udp(),
        direct_only: graph.root().direct_only(),
    })
}
pub(crate) fn validate_client(config: &ResolvedClientConfig, first: bool) -> std::io::Result<()> {
    crate::sudoku_mask::validate_resolved_client(&config.protocol, &config.transport)?;
    config.validate_quic_key_exchange(first)?;
    crate::xhttp::connector::validate_browser_route(config, first)?;
    crate::quic_client::validate_resolved(config, first)
}

pub(crate) fn build_initial_hop(
    config: &ResolvedClientConfig,
    first_proxy_address: Option<&crate::address::NetLocation>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<InitialHopEntry> {
    if let crate::config::ResolvedClientProxyConfig::Wireguard(reference) = &config.protocol {
        return wireguard_hop(reference);
    }
    let socket =
        SocketConnectorImpl::from_config_with_limits(config, first_proxy_address, limits, factory)
            .map(|s| Arc::new(s) as Arc<dyn SocketConnector>)?;

    if config.protocol.is_direct() {
        return Ok(InitialHopEntry::Direct(socket));
    }
    let proxy = required_proxy(config, resolver, factory)?;
    Ok(InitialHopEntry::Proxy { socket, proxy })
}
fn wireguard_hop(
    reference: &crate::config::ResolvedWireguardClientConfig,
) -> std::io::Result<InitialHopEntry> {
    crate::config::wireguard::resolve_backend(
        reference.backend,
        reference.amnezia.as_ref(),
        reference.peer_client_chain.is_some(),
        blazecore_domain::data_plane::Role::Client,
    )?;
    let connector = reference.connector.clone().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "WireGuard endpoint registry has not been prepared",
        )
    })?;
    Ok(InitialHopEntry::Wireguard(connector))
}
fn required_proxy(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Box<dyn ProxyConnector>> {
    create_proxy_connector_for_workers(config.clone(), resolver, factory)?.ok_or_else(|| {
        std::io::Error::other("Missing proxy connector for non-direct configuration")
    })
}
fn fixed_layout(hops: &[ResolvedClientConfig]) -> std::io::Result<blazecore_domain::graph::Layout> {
    use blazecore_domain::graph::{LeafKey, Node};
    let nodes = hops
        .iter()
        .enumerate()
        .map(|(index, config)| {
            Node::leaf(
                LeafKey(index),
                crate::config::composition::position_restrictions(config),
            )
        })
        .collect();
    Layout::new(Node::sequence(nodes)).map_err(|error| fixed_layout_error(error, hops))
}

fn fixed_layout_error(
    error: blazecore_domain::graph::GraphError,
    hops: &[ResolvedClientConfig],
) -> std::io::Error {
    use blazecore_domain::graph::GraphError;
    let GraphError::InitialOnly { leaf, offset } = error else {
        return crate::config::composition::invalid(
            "client composition exceeds 16384 nodes or 64 hops",
        );
    };
    crate::config::composition::position_error(&hops[leaf.0], offset)
}

/// Find the first proxy address in the chain (for socket connector target).
fn find_first_proxy_address(hops: &[ResolvedClientConfig]) -> Option<&crate::address::NetLocation> {
    hops.iter()
        .find(|config| !config.protocol.is_direct())
        .map(|config| &config.address)
}

/// Build a "direct" ClientChainGroup (no proxy, just socket connection).
#[cfg(test)]
pub fn build_direct_chain_group(
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientChainGroup {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_direct_group(resolver)
}

/// Build a ClientChainGroup from config chains.
#[cfg(test)]
pub fn build_client_chain_group(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientChainGroup {
    try_build_client_chain_group(client_chains, resolver, resources)
        .expect("Failed to create client chain group")
}

#[cfg(test)]
pub fn try_build_client_chain_group(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientChainGroup> {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_group(client_chains, resolver, resources.limits())
}

pub fn build_client_chain_group_with_limits(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientChainGroup> {
    let chains: Vec<ClientProxyChain> = if client_chains.is_empty() {
        vec![build_client_proxy_chain_with_limits(
            crate::option_util::OneOrSome::One(ResolvedClientHop::Single(
                ResolvedClientConfig::default(),
            )),
            resolver,
            limits,
            factory,
        )?]
    } else {
        client_chains
            .into_vec()
            .into_iter()
            .map(|chain| {
                build_client_proxy_chain_with_limits(chain.hops, resolver.clone(), limits, factory)
            })
            .collect::<std::io::Result<_>>()?
    };

    Ok(ClientChainGroup::new(chains))
}

#[cfg(test)]
mod tests;
