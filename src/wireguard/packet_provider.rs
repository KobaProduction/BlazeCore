//! Provider ownership for the portable raw-IP packet plane.

use super::{
    backend::Backend,
    io::{IpSink, IpSource},
    peer::{OuterRoute, OuterUdp, PreparedPeer, build_outer_chain},
    peer_refresh::{PeerRefresh, next_updates},
};
use crate::{
    atomic::AtomicU64,
    clock::RuntimeClock,
    config::{
        GlobalLimits, ValidatedConfigs,
        wireguard::{WireguardBackendPlan, WireguardDeviceConfig},
    },
    packet_router::Attachment,
    resolver::Resolver,
    resources::ResourceScope,
    socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory,
    thread_util::WorkerCount,
};
use std::{io, sync::Arc};
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

pub(crate) struct Prepared {
    config: WireguardDeviceConfig,
    backend: WireguardBackendPlan,
    peers: Vec<PreparedPeer>,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    resources: Arc<ResourceScope>,
    workers: WorkerCount,
    clock: Arc<RuntimeClock>,
    egress: EgressSockets,
    #[cfg(windows)]
    windows_bridge: Option<uuid::Uuid>,
}

#[cfg(any(target_os = "linux", windows))]
fn system_routes(config: &WireguardDeviceConfig) -> bool {
    config.peer_client_chain.is_none() && config.bind_interface.is_none()
}

#[cfg(windows)]
fn windows_bridge(
    config: &WireguardDeviceConfig,
    validated: &ValidatedConfigs,
) -> io::Result<Option<uuid::Uuid>> {
    if !system_routes(config) {
        return Ok(None);
    }
    validated
        .windows_wireguard
        .as_ref()
        .and_then(|native| {
            let bridge = native.packet_bridge.as_ref()?;
            native
                .forwarding
                .iter()
                .any(|rule| {
                    rule.egress_guid == bridge.adapter_guid && rule.destination.prefix() == 0
                })
                .then_some(bridge)
        })
        .map(|bridge| uuid::Uuid::parse_str(&bridge.adapter_guid))
        .transpose()
        .map_err(io::Error::other)
}
async fn resolve_peers(
    config: &WireguardDeviceConfig,
    resolver: &Arc<dyn Resolver>,
    _validated: &ValidatedConfigs,
) -> io::Result<Vec<PreparedPeer>> {
    let mut peers = Vec::new();
    for peer in &config.peers {
        peers.push(PreparedPeer::resolve(config, peer, resolver).await?);
    }
    #[cfg(target_os = "linux")]
    if system_routes(config)
        && let Some(native) = &_validated.linux_wireguard
    {
        for peer in &mut peers {
            peer.retain_transport_endpoints(|ip| {
                if native.transport_routes_to_bridge(ip) {
                    return crate::socket_policy::local_address(ip, None).map(|local| !local);
                }
                Ok(false)
            })?;
        }
    }
    Ok(peers)
}
impl Prepared {
    pub(crate) async fn new(
        config: WireguardDeviceConfig,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        validated: &ValidatedConfigs,
    ) -> io::Result<Self> {
        let limits = validated.global_limits;
        let backend = config.prepare_raw_backend()?;
        build_outer_chain(&config, resolver.clone(), limits, transport)?;
        let peers = resolve_peers(&config, &resolver, validated).await?;
        Ok(Self {
            #[cfg(windows)]
            windows_bridge: windows_bridge(&config, validated)?,
            config,
            backend,
            peers,
            resolver,
            limits,
            resources: transport.resources().clone(),
            workers: transport.workers(),
            clock: transport.clock().clone(),
            egress: transport.egress().clone(),
        })
    }

    fn open(&self, drops: Arc<AtomicU64>) -> io::Result<OuterUdp> {
        let transport =
            ClientTransportFactory::new(&self.resources, self.workers, &self.clock, &self.egress);
        let carrier =
            build_outer_chain(&self.config, self.resolver.clone(), self.limits, &transport)?;
        #[cfg(windows)]
        let checked_peers = self.checked_windows_peers()?;
        #[cfg(windows)]
        let prepared_peers = checked_peers.as_ref();
        #[cfg(not(windows))]
        let prepared_peers = self.peers.as_slice();
        OuterRoute {
            config: &self.config,
            peers: prepared_peers,
        }
        .open(carrier, self.resolver.clone(), &transport, drops)
    }
    fn ip_pair(&self, port: Attachment) -> super::backend::IpPair {
        super::backend::IpPair {
            sink: IpSink {
                sender: port.input,
                wake: None,
                mtu: self.config.mtu,
                drops: port.drops,
                budget: Some(port.budget),
            },
            source: IpSource {
                receiver: port.output,
                #[cfg(feature = "wireguard")]
                mtu: self.config.mtu,
            },
        }
    }
    #[cfg(windows)]
    fn guard_bridge(&self, mut outer: OuterUdp) -> OuterUdp {
        if let Some(bridge) = self.windows_bridge {
            outer
                .factory
                .guard_windows_bridge(bridge, self.resources.network_revision().clone());
        }
        outer
    }
    pub(crate) async fn start(
        &self,
        port: Attachment,
        cancel: CancellationToken,
    ) -> io::Result<Running> {
        let outer = self.open(port.drops.clone())?;
        #[cfg(windows)]
        let outer = self.guard_bridge(outer);
        let ip = self.ip_pair(port);
        let provider = self.backend.provider;
        let device = Backend::start(provider, &self.config, outer.peers, outer.factory, ip).await?;
        let task = tokio::spawn(supervise(
            self.config.id.clone(),
            device,
            outer.refresh,
            outer.released,
            cancel.clone(),
        ));
        Ok(Running { task, cancel })
    }
    #[cfg(windows)]
    fn checked_windows_peers(&self) -> io::Result<std::borrow::Cow<'_, [PreparedPeer]>> {
        let Some(bridge) = self.windows_bridge else {
            return Ok(std::borrow::Cow::Borrowed(&self.peers));
        };
        let routes_to_bridge = crate::desktop::bridge_transport_route(bridge)?;
        let mut peers = self.peers.clone();
        for peer in &mut peers {
            peer.retain_transport_endpoints(&routes_to_bridge)?;
        }
        Ok(std::borrow::Cow::Owned(peers))
    }
}

async fn supervise(
    name: String,
    mut device: Backend,
    mut refresh: Option<PeerRefresh>,
    released: oneshot::Receiver<()>,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = device.wait() => {
                log::error!("raw IP tunnel endpoint {name} stopped unexpectedly");
            }
            updates = next_updates(&mut refresh) => {
                if apply_updates(&name, &mut device, updates).await {
                    continue;
                }
            }
        }
        shutdown.cancel();
        break;
    }
    device.stop().await;
    let _ = released.await;
}

async fn apply_updates(
    name: &str,
    device: &mut Backend,
    updates: Vec<super::peer_refresh::PeerEndpointUpdate>,
) -> bool {
    if let Err(error) = device.update_endpoints(updates).await {
        log::error!("raw IP tunnel endpoint {name} could not update peer addresses: {error}");
        return false;
    }
    true
}
pub(crate) struct Running {
    task: JoinHandle<()>,
    cancel: CancellationToken,
}
impl Running {
    pub(crate) async fn stop(mut self) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
