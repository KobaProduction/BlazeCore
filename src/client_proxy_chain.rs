//! Client proxy chain implementation for multi-hop proxy connections.
//!
//! Policy selects a complete path before dialing. Fixed paths and composed choices
//! share execution without introducing another layer of per-hop selection.
//!
//! ## Design: InitialHopEntry for Hop 0
//!
//! Hop 0 is fundamentally different from subsequent hops:
//! - **Hop 0**: Creates socket AND optionally sets up protocol (if not direct)
//! - **Hops 1+**: Only set up protocol on existing stream
//!
//! To handle mixed pools at hop 0 (e.g., direct + various proxy types), we use
//! `InitialHopEntry` which pairs socket and proxy together, ensuring they are
//! always selected atomically during round-robin.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use blazecore_domain::anti_dpi::{
    ProfileStrategies, Strategy, TcpInspectionSettings, TcpProfileDecision, TcpProtocol,
    TcpRejectReason, UdpProfiles, UdpProtocolProfiles,
};
use blazecore_domain::endpoint::DirectIpFamily;
use blazecore_domain::group_selection::{
    ChainCapabilities, Cursor, GroupError, GroupPlan, Purpose,
};
use log::debug;

use crate::address::{NetLocation, ResolvedLocation};
pub(crate) use crate::anti_dpi::TcpPrefix;
use crate::anti_dpi::{PreparedSplits, UdpFirstProtocol};
use crate::async_stream::AsyncMessageStream;
use crate::control::catalog::{MemberOrigin, RuleDescription};
use crate::control::connection_notes::{self, Phase};
use crate::control::flows::{FlowContext, FlowGuard, FlowInfo};
use crate::resolver::Resolver;
use crate::tcp::carrier_dialer::{CarrierDialer, QuicCarrier, RouteKey};
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp::tcp_handler::TcpClientSetupResult;

pub(crate) mod composition;

mod carrier;
mod group;
mod load;
mod path;
mod stream;
mod target;
mod udp;
pub(crate) use udp::UdpSelection;

pub(crate) use stream::{ConnectedTcp, DialedTcp};
use stream::{auto_requires_tls, required_profile_error};
fn defers_udp_socket(strategy: UdpProfiles) -> bool {
    matches!(
        strategy, UdpProfiles::ByProtocol(map) if map.can_reject()
    )
}

/// Entry in the initial hop (hop 0) pool.
///
/// Each entry pairs socket creation with optional protocol setup,
/// ensuring they are always selected together during round-robin.
pub enum InitialHopEntry {
    /// Direct connection - socket only, no protocol setup.
    /// Connects directly to the next hop's proxy or final destination.
    Direct(Arc<dyn SocketConnector>),
    Wireguard(Arc<dyn SocketConnector>),

    /// Proxy connection - socket + protocol setup paired together.
    /// Socket connects to proxy_location, then protocol wraps the stream.
    Proxy {
        socket: Arc<dyn SocketConnector>,
        proxy: Box<dyn ProxyConnector>,
    },
}

impl std::fmt::Debug for InitialHopEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InitialHopEntry::Direct(socket) => f.debug_tuple("Direct").field(socket).finish(),
            InitialHopEntry::Wireguard(socket) => f.debug_tuple("Wireguard").field(socket).finish(),
            InitialHopEntry::Proxy { socket, proxy } => f
                .debug_struct("Proxy")
                .field("socket", socket)
                .field("proxy_location", &proxy.proxy_location())
                .finish(),
        }
    }
}

impl InitialHopEntry {
    fn socket(&self) -> &Arc<dyn SocketConnector> {
        match self {
            Self::Direct(socket) | Self::Wireguard(socket) | Self::Proxy { socket, .. } => socket,
        }
    }

    /// Returns true if this entry supports UDP.
    #[cfg(test)]
    fn supports_udp(&self) -> bool {
        match self {
            InitialHopEntry::Direct(_) | InitialHopEntry::Wireguard(_) => true,
            InitialHopEntry::Proxy { proxy, .. } => proxy.supports_udp(),
        }
    }
}

/// A fixed path or a composition whose policy selects one complete path per flow.
pub struct ClientProxyChain {
    plan: ChainPlan,
}

enum ChainPlan {
    Fixed(SelectedPath),
    Composed(Arc<composition::Composition>),
}

/// Connector identities and origins selected before any transport is opened.
#[derive(Clone, Debug)]
struct SelectedPath {
    loads: load::Reservations,
    initial: Arc<InitialHopEntry>,
    subsequent: Vec<Arc<dyn ProxyConnector>>,
    origins: Vec<Option<MemberOrigin>>,
    // Leading groups per origin omitted only from reporting; policy ancestry stays intact.
    shared_groups: Vec<usize>,
    capabilities: blazecore_domain::graph::PathCapabilities,
}

impl std::fmt::Debug for ClientProxyChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientProxyChain")
            .field("num_hops", &self.num_hops())
            .field("supports_udp", &self.supports_udp())
            .finish()
    }
}

impl ClientProxyChain {
    #[cfg(unix)]
    pub(crate) fn tcp_selection_indices(&self) -> Vec<u32> {
        match &self.plan {
            ChainPlan::Fixed(_) => Vec::new(),
            ChainPlan::Composed(composition) => composition.tcp_selection_indices(),
        }
    }

    #[cfg(unix)]
    pub(crate) fn restore_tcp_selection_indices(&mut self, indices: &[u32]) {
        match &self.plan {
            ChainPlan::Fixed(_) => assert!(indices.is_empty()),
            ChainPlan::Composed(composition) => composition.restore_tcp_selection_indices(indices),
        }
    }

    pub(crate) fn composed(
        hops: crate::option_util::OneOrSome<crate::config::ResolvedClientHop>,
        resolver: Arc<dyn Resolver>,
        limits: crate::config::GlobalLimits,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            plan: ChainPlan::Composed(composition::Composition::build(
                hops, resolver, limits, factory,
            )?),
        })
    }

    /// Creates round-robin choices from connector pools.
    #[cfg(test)]
    pub fn new(
        mut initial_hop: Vec<InitialHopEntry>,
        subsequent_hops: Vec<Vec<Box<dyn ProxyConnector>>>,
    ) -> Self {
        assert!(
            !initial_hop.is_empty(),
            "ClientProxyChain must have at least one initial hop entry"
        );
        assert!(subsequent_hops.iter().all(|hop| !hop.is_empty()));
        if initial_hop.len() == 1 && subsequent_hops.iter().all(|hop| hop.len() == 1) {
            return Self::fixed(
                initial_hop.pop().unwrap(),
                subsequent_hops.into_iter().flatten().collect(),
                Vec::new(),
            );
        }
        Self {
            plan: ChainPlan::Composed(composition::Composition::from_connectors(
                initial_hop,
                subsequent_hops,
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn fixed(
        initial: InitialHopEntry,
        subsequent: Vec<Box<dyn ProxyConnector>>,
        origins: Vec<Option<MemberOrigin>>,
    ) -> Self {
        use blazecore_domain::graph::{LeafCapabilities, PathCapabilities};
        let first = LeafCapabilities {
            direct: matches!(initial, InitialHopEntry::Direct(_)),
            udp: initial.supports_udp().into(),
        };
        let capabilities = PathCapabilities::from_leaves(std::iter::once(first).chain(
            subsequent.iter().map(|proxy| LeafCapabilities {
                direct: false,
                udp: proxy.supports_udp().into(),
            }),
        ));
        Self::fixed_with_capabilities(initial, subsequent, origins, capabilities)
    }

    pub(crate) fn fixed_with_capabilities(
        initial: InitialHopEntry,
        subsequent: Vec<Box<dyn ProxyConnector>>,
        origins: Vec<Option<MemberOrigin>>,
        capabilities: blazecore_domain::graph::PathCapabilities,
    ) -> Self {
        Self {
            plan: ChainPlan::Fixed(SelectedPath {
                loads: Vec::new(),
                initial: Arc::new(initial),
                subsequent: subsequent.into_iter().map(Arc::from).collect(),
                shared_groups: vec![0; origins.len()],
                origins,
                capabilities,
            }),
        }
    }

    fn select(&self, udp: bool) -> std::io::Result<std::borrow::Cow<'_, SelectedPath>> {
        match &self.plan {
            ChainPlan::Fixed(path) => {
                if udp && !path.supports_udp() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "Chain does not support UDP",
                    ));
                }
                Ok(std::borrow::Cow::Borrowed(path))
            }
            ChainPlan::Composed(composition) => {
                composition.select(udp).map(std::borrow::Cow::Owned)
            }
        }
    }

    #[cfg(test)]
    fn composition(&self) -> Option<&Arc<composition::Composition>> {
        match &self.plan {
            ChainPlan::Fixed(_) => None,
            ChainPlan::Composed(composition) => Some(composition),
        }
    }

    #[cfg(test)]
    fn select_indices(&self, udp: bool) -> std::io::Result<Vec<usize>> {
        match &self.plan {
            ChainPlan::Fixed(_) => Ok(vec![0; self.select(udp)?.num_hops()]),
            ChainPlan::Composed(composition) => composition.test_select_indices(udp),
        }
    }

    #[cfg(any(
        test,
        all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )
    ))]
    pub(crate) fn record_carrier_demand(&self) {
        if crate::control::url_test::is_background() {
            return;
        }
        match &self.plan {
            ChainPlan::Composed(composition) => composition.record_demand(),
            ChainPlan::Fixed(path) => {
                path.touch_automatic(false);
                if let InitialHopEntry::Wireguard(socket) = path.initial.as_ref() {
                    socket.record_demand();
                }
            }
        }
    }

    /// Returns the maximum physical hop count across the configured paths.
    pub fn num_hops(&self) -> usize {
        match &self.plan {
            ChainPlan::Fixed(path) => path.num_hops(),
            ChainPlan::Composed(composition) => composition.num_hops(),
        }
    }

    pub fn supports_udp(&self) -> bool {
        match &self.plan {
            ChainPlan::Fixed(path) => path.supports_udp(),
            ChainPlan::Composed(composition) => composition.supports_udp(),
        }
    }

    pub fn is_direct_only(&self) -> bool {
        match &self.plan {
            ChainPlan::Fixed(path) => path.is_direct_only(),
            ChainPlan::Composed(composition) => composition.direct_only(),
        }
    }

    fn may_connect_directly(&self) -> bool {
        match &self.plan {
            ChainPlan::Fixed(path) => path.is_direct_only(),
            ChainPlan::Composed(composition) => composition.may_connect_directly(),
        }
    }

    pub async fn connect_tcp(
        &self,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.connect_tcp_observed(remote_location, resolver, None)
            .await
    }

    #[cfg(any(unix, test))]
    pub(crate) async fn connect_tcp_pinned(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let path = self.select(false)?;
        path.with_route_activity(async {
            let mut route = path.selected_route(&path.destination_dns(resolver));
            route.pin_proxies().await?;
            route.connect(target).await
        })
        .await
    }

    async fn connect_tcp_observed(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        names: Option<&mut Vec<String>>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let path = self.select(false)?;
        if let Some(names) = names {
            *names = path.route_names();
        }
        path.with_route_activity(path.connect_tcp(target, resolver))
            .await
    }

    #[cfg(any(
        test,
        all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg"))
    ))]
    pub async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let path = self.select(true)?;
        path.with_route_activity(path.connect_udp(resolver, target, None, None))
            .await
    }
}

#[derive(Debug)]
struct PinnedProxies {
    endpoints: std::collections::HashMap<NetLocation, Vec<std::net::SocketAddr>>,
    extra_attempts: tokio::sync::Semaphore,
}

#[derive(Clone, Debug)]
struct SelectedRoute {
    socket: Arc<dyn SocketConnector>,
    initial: Option<Arc<InitialHopEntry>>,
    subsequent: Vec<Arc<dyn ProxyConnector>>,
    resolver: Arc<dyn Resolver>,
    pinned_proxies: Option<Arc<PinnedProxies>>,
}

#[cfg(test)]
mod carrier_tests;
/// A group of proxy chains for round-robin selection.
pub struct ClientChainGroup {
    description: Option<Arc<RuleDescription>>,
    // Keep the compiled plan off ordinary rules that do not use a profile.
    anti_dpi: Option<Box<ProfileStrategies>>,
    anti_dpi_auto: Option<Box<crate::outbound_selection::AutoProfile>>,
    chains: Vec<ClientProxyChain>,
    next_tcp_index: AtomicU32,
    plan: GroupPlan,
    next_udp_index: AtomicU32,
}

fn bind_selectors<'a>(guard: &mut FlowGuard, origins: impl Iterator<Item = &'a MemberOrigin>) {
    for origin in origins {
        for (group, member) in &origin.path {
            if let Some(binding) = origin.selection.bind(group, member, &guard.entry) {
                guard.bindings.push(binding);
            }
        }
    }
}

fn register_flow(
    (description, context): (&RuleDescription, &FlowContext),
    network: &str,
    target: &ResolvedLocation,
    mut path: Vec<String>,
    mut info: FlowInfo,
) -> FlowGuard {
    info.policy_target = Some(description.proxy.clone());
    if !path.contains(&description.proxy) {
        path.push(description.proxy.clone());
    }
    context.register(network, target, path, &description.payload, info)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../benches/path_measurement.rs"]
mod path_measurement;

#[cfg(all(test, target_os = "linux"))]
mod lifecycle_tests;
