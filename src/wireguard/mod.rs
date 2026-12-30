#[cfg(feature = "amneziawg")]
mod amnezia;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod backend;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod detour;
#[cfg(all(
    any(feature = "flow-stack", not(target_os = "linux")),
    any(feature = "wireguard", feature = "amneziawg")
))]
mod flow;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod io;
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) mod live;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub(crate) mod packet_provider;
#[cfg(all(test, feature = "wireguard", feature = "amneziawg"))]
mod packet_wire_tests;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod peer;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod peer_refresh;
#[cfg(all(test, feature = "wireguard"))]
#[path = "../../tests/cases/wireguard_support.rs"]
pub(crate) mod test_support;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod traffic;

use ipnetwork::IpNetwork;

tokio::task_local! {
    static FLOW_PEER: std::sync::Arc<crate::ip_stack::packet::PeerLease>;
}

pub(crate) fn flow_dimensions() -> Option<crate::traffic::query::Dimensions> {
    FLOW_PEER.try_with(|peer| peer.dimensions.clone()).ok()
}

#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
pub(crate) fn flow_peer() -> crate::ip_stack::packet::PeerBinding {
    crate::ip_stack::packet::PeerBinding(FLOW_PEER.try_with(std::sync::Arc::clone).ok())
}

#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
pub(crate) async fn with_peer<F: std::future::Future>(
    binding: crate::ip_stack::packet::PeerBinding,
    future: F,
) {
    if let Some(peer) = binding.0 {
        tokio::select! {
            biased;
            () = peer.retired.cancelled() => {}
            _ = FLOW_PEER.scope(peer.clone(), future) => {}
        }
    } else {
        let _ = future.await;
    }
}
use std::io as stdio;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
use std::net::SocketAddr;
#[cfg(all(test, feature = "wireguard"))]
use std::sync::Arc;

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
use crate::config::wireguard::{
    WireguardBackendPlan, WireguardDeviceConfig, WireguardKey, backend_rejection_reason,
};
use crate::{
    config::ValidatedConfigs, dns::DnsRegistry, tcp::chain_builder::ClientTransportFactory,
};
#[cfg(all(test, feature = "wireguard"))]
use crate::{socket_util::EgressSockets, thread_util::WorkerCount};

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
fn canonical_socket_addr(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

// Applies to the AmneziaWG backend and the existing UDP detour carrier.
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub(crate) const MAX_DATAGRAM: usize = 2048;

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
#[derive(Clone, Debug)]
struct PeerSettings {
    meter: Option<std::sync::Arc<traffic::PeerMeter>>,
    public_key: WireguardKey,
    preshared_key: Option<WireguardKey>,
    allowed_ips: Vec<IpNetwork>,
    endpoint: Option<SocketAddr>,
    keepalive: Option<u16>,
}

#[derive(Default)]
pub(crate) struct Prepared {
    packet: Option<crate::packet_router::Prepared>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    endpoints: Vec<flow::PreparedEndpoint>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    echo_probes: Vec<flow::PreparedEchoProbe>,
}

impl Prepared {
    pub(crate) fn validate_probe(&self) -> stdio::Result<()> {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        if !self.echo_probes.is_empty()
            || self.endpoints.iter().any(|endpoint| endpoint.is_inbound())
        {
            return Err(stdio::ErrorKind::InvalidInput.into());
        }
        if self.packet.is_some() {
            return Err(stdio::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    #[cfg(not(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    )))]
    pub(crate) async fn probe_echo(
        &self,
        _: std::net::IpAddr,
        _: std::time::Duration,
    ) -> stdio::Result<std::time::Duration> {
        Err(stdio::ErrorKind::Unsupported.into())
    }

    #[cfg(all(test, feature = "wireguard"))]
    pub async fn new(
        validated: &mut ValidatedConfigs,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> stdio::Result<Self> {
        Self::with_forbidden(validated, &[], resources).await
    }

    #[cfg(all(test, feature = "wireguard"))]
    pub async fn with_forbidden(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> stdio::Result<Self> {
        let clock = Arc::new(crate::clock::RuntimeClock::default());
        let transport = ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        );
        Self::for_workers(validated, inherited, &transport).await
    }

    #[cfg(any(
        test,
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi")
    ))]
    pub(crate) async fn for_workers(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
        transport: &ClientTransportFactory<'_>,
    ) -> stdio::Result<Self> {
        Self::for_reload(validated, inherited, transport, None).await
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn server_directory(&self) -> live::Directory {
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        let mut servers = self.flow_servers();
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        let mut servers = live::Directory::new();
        if let Some(packet) = &self.packet {
            servers.extend(packet.servers());
        }
        servers
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    async fn prepare_resolved(
        validated: &mut ValidatedConfigs,
        ranges: &[IpNetwork],
        transport: &ClientTransportFactory<'_>,
        previous: Option<&Self>,
    ) -> stdio::Result<(Self, std::sync::Arc<dyn crate::resolver::Resolver>)> {
        let resolver =
            crate::dns::wireguard_endpoint_resolver(validated, ranges, transport).await?;
        let prepared =
            Self::prepare_endpoints(validated, resolver.clone(), transport, previous).await?;
        Ok((prepared, resolver))
    }

    pub(crate) async fn for_reload(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
        transport: &ClientTransportFactory<'_>,
        previous: Option<&Self>,
    ) -> stdio::Result<Self> {
        let ranges = validated_ranges(validated, inherited)?;
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        let (mut prepared, resolver) =
            Self::prepare_resolved(validated, &ranges, transport, previous).await?;
        #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
        let mut prepared = Self::prepare_endpoints(validated, transport, previous).await?;
        prepared.packet = crate::packet_router::Prepared::new(
            validated,
            &ranges,
            transport,
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            resolver,
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            previous.and_then(|prepared| prepared.packet.as_ref()),
        )
        .await?;
        Ok(prepared)
    }

    #[cfg(not(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    )))]
    async fn prepare_endpoints(
        _validated: &mut ValidatedConfigs,
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))] _resolver: std::sync::Arc<
            dyn crate::resolver::Resolver,
        >,
        _transport: &ClientTransportFactory<'_>,
        _previous: Option<&Self>,
    ) -> stdio::Result<Self> {
        Ok(Self::default())
    }

    /// Stage only client devices. Packet routers and bound servers require
    /// ownership transfer of their sockets before they can be replaced.
    pub(crate) async fn stage_clients(
        &self,
        dns: &mut DnsRegistry,
        active: &Running,
    ) -> stdio::Result<Running> {
        if self.packet.is_some() || active.packet.is_some() {
            return Err(stdio::Error::other(
                "packet router cannot be changed in place",
            ));
        }
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        return self.stage_endpoints(dns, active).await;
        #[cfg(not(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )))]
        {
            let _ = dns;
            Ok(Running::default())
        }
    }

    pub(crate) fn commit_clients(&self, active: &mut Running, staged: Running) -> Running {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        let staged = self.retain_endpoints(active, staged);
        std::mem::replace(active, staged)
    }

    pub async fn start(&self, dns: &mut DnsRegistry, running: &mut Running) -> stdio::Result<()> {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        self.start_endpoints(dns, running).await?;
        if let Some(packet) = &self.packet {
            running.packet = Some(packet.start().await?);
        }
        #[cfg(not(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )))]
        let _ = (dns, running);
        Ok(())
    }
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
fn report_backend_fallback(
    index: usize,
    config: &WireguardDeviceConfig,
    backend: WireguardBackendPlan,
) {
    if let Some(rejected) = backend.fallback_from {
        let role = if config.inbound.is_some() {
            "server"
        } else {
            "client"
        };
        log::info!(
            "Tunnel endpoint {} ({role}) planned {:?} during preparation because {:?} was unavailable ({})",
            index + 1,
            backend.provider,
            rejected.plane,
            backend_rejection_reason(rejected.reason),
        );
    }
}

fn validated_ranges(
    validated: &mut ValidatedConfigs,
    inherited: &[IpNetwork],
) -> stdio::Result<Vec<IpNetwork>> {
    #[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
    require_enabled_backends(validated)?;
    let mut ranges = fake_ip_ranges(validated)?;
    ranges.extend_from_slice(inherited);
    if !ranges.is_empty() {
        ranges.extend(
            crate::config::tun_endpoint_ips(&validated.configs)
                .map(|ip| IpNetwork::from(ip.to_canonical())),
        );
        validated.validate_network_endpoints(&ranges)?;
    }
    #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
    if validated
        .wireguard_endpoints
        .iter()
        .any(|device| device.traffic == crate::config::wireguard::WireguardTraffic::TcpUdp)
    {
        return Err(crate::config::wireguard::flow_stack_unavailable());
    }
    Ok(ranges)
}

fn fake_ip_ranges(validated: &ValidatedConfigs) -> stdio::Result<Vec<IpNetwork>> {
    let ranges: Result<Vec<IpNetwork>, _> = validated
        .dns_groups
        .iter()
        .filter_map(|group| group.fake_ip.as_ref())
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse())
        .collect();
    ranges.map_err(stdio::Error::other)
}

#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
fn require_enabled_backends(validated: &mut ValidatedConfigs) -> stdio::Result<()> {
    #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
    for endpoint in &validated.wireguard_endpoints {
        endpoint.validate()?;
    }
    require_server_backends(validated)?;
    validated.visit_clients(&mut require_client_backend)?;
    if let Some(catalog) = &mut validated.catalog {
        for node in catalog.nodes.values_mut() {
            if let crate::control::catalog::CatalogNode::Leaf(client) = node {
                crate::config::resolved_visit::visit_client(client, &mut require_client_backend)?;
            }
        }
    }
    Ok(())
}

#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
fn require_server_backends(validated: &ValidatedConfigs) -> stdio::Result<()> {
    use crate::config::{ResolvedConfig, ResolvedServerProxyConfig, wireguard::resolve_backend};
    use blazecore_domain::data_plane::Role;
    for config in &validated.configs {
        if let ResolvedConfig::Server(server) = config
            && let ResolvedServerProxyConfig::Wireguard(protocol) = &server.protocol
        {
            resolve_backend(
                protocol.backend,
                protocol.amnezia.as_ref(),
                protocol.peer_client_chain.is_some(),
                Role::Server,
            )?;
        }
    }
    Ok(())
}
#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
fn require_client_backend(client: &mut crate::config::ResolvedClientConfig) -> stdio::Result<()> {
    use crate::config::{ResolvedClientProxyConfig, wireguard::resolve_backend};
    use blazecore_domain::data_plane::Role;
    if let ResolvedClientProxyConfig::Wireguard(protocol) = &client.protocol {
        resolve_backend(
            protocol.backend,
            protocol.amnezia.as_ref(),
            protocol.peer_client_chain.is_some(),
            Role::Client,
        )?;
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Running {
    packet: Option<crate::packet_router::Running>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    endpoints: Vec<flow::EndpointRuntime>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    retained_bindings: Vec<std::sync::Arc<flow::Connector>>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    echo_probes: Vec<flow::ProbeRuntime>,
}

impl Running {
    pub(crate) fn has_clients(&self) -> bool {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        if !self.endpoints.is_empty() {
            return true;
        }
        self.packet.is_some()
    }

    pub async fn stop(&mut self) {
        if let Some(packet) = &mut self.packet {
            packet.stop().await;
        }
        self.packet = None;
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        self.stop_endpoints().await;
    }
}
