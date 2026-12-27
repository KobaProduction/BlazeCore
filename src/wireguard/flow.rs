//! Routed WireGuard endpoints backed by the userspace flow stack.

use async_trait::async_trait;
use ipnetwork::IpNetwork;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt, io as stdio,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
#[cfg(all(test, feature = "wireguard"))]
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    client_proxy_selector::ClientProxySelector,
    config::{
        ResolvedClientProxyConfig, ValidatedConfigs,
        wireguard::{WireguardBackendPlan, WireguardDeviceConfig, WireguardTraffic},
    },
    dns::DnsRegistry,
    ip_stack::driver::{PacketStack, StackHandle},
    resolver::{Resolver, resolve_addresses},
    socket_util::EgressSockets,
    tcp::{chain_builder::ClientTransportFactory, socket_connector::SocketConnector},
    thread_util::WorkerCount,
};

use super::live::{self, Server};
use super::peer::{OuterRoute, PreparedPeer, build_outer_chain};
use super::{Prepared, Running, backend, canonical_socket_addr, io, report_backend_fallback};

#[path = "echo_probe.rs"]
mod echo_probe;
pub(super) use echo_probe::{PreparedEchoProbe, ProbeRuntime};
mod inbound;
mod prepare;
mod replacement;
mod runtime;

#[cfg(all(test, feature = "wireguard"))]
#[path = "tests.rs"]
mod tests;

pub(super) struct Connector {
    server: Option<Arc<Server>>,
    name: String,
    active: Mutex<Option<ActiveEndpoint>>,
    addresses: Vec<IpAddr>,
    routes: Vec<IpNetwork>,
}

#[derive(Clone)]
struct ActiveEndpoint {
    handle: StackHandle,
    carrier: Option<Arc<crate::client_proxy_chain::ClientProxyChain>>,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireguardConnector")
            .field("endpoint", &self.name)
            .finish()
    }
}

impl Connector {
    fn handle(&self) -> stdio::Result<StackHandle> {
        let active = self.active.lock().clone().ok_or_else(|| {
            stdio::Error::new(
                stdio::ErrorKind::NotConnected,
                format!("WireGuard endpoint {} is not active", self.name),
            )
        })?;
        if let Some(carrier) = active.carrier {
            carrier.record_carrier_demand();
        }
        Ok(active.handle)
    }
    async fn echo(
        &self,
        target: IpAddr,
        timeout: std::time::Duration,
    ) -> stdio::Result<std::time::Duration> {
        if !self.reachable(SocketAddr::new(target, 0)) {
            return Err(stdio::ErrorKind::AddrNotAvailable.into());
        }
        let local = self
            .addresses
            .iter()
            .copied()
            .find(|local| local.is_ipv4() == target.is_ipv4())
            .ok_or(stdio::ErrorKind::AddrNotAvailable)?;
        self.handle()?.echo(local, target, timeout).await
    }

    fn reachable(&self, address: SocketAddr) -> bool {
        self.addresses
            .iter()
            .any(|ip| ip.is_ipv4() == address.is_ipv4())
            && self
                .routes
                .iter()
                .any(|network| network.contains(address.ip()))
    }
    async fn destinations(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> stdio::Result<Vec<SocketAddr>> {
        let addresses = if let Some(address) = target.resolved_addr() {
            vec![address]
        } else {
            resolve_addresses(resolver, target.location()).await?
        };
        let addresses: Vec<_> = addresses
            .into_iter()
            .map(canonical_socket_addr)
            .filter(|address| self.reachable(*address))
            .collect();
        if addresses.is_empty() {
            return Err(stdio::Error::new(
                stdio::ErrorKind::AddrNotAvailable,
                "WireGuard destination has no allowed route or local address family",
            ));
        }
        Ok(addresses)
    }
}

#[async_trait]
impl SocketConnector for Connector {
    fn record_demand(&self) {
        let carrier = self
            .active
            .lock()
            .as_ref()
            .and_then(|active| active.carrier.clone());
        if let Some(carrier) = carrier {
            carrier.record_carrier_demand();
        }
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> stdio::Result<Box<dyn AsyncStream>> {
        let handle = self.handle()?;
        let addresses = self.destinations(resolver, target).await?;
        let stream =
            crate::tcp::socket_connector_impl::connect_tcp_candidates(addresses, |address| {
                Ok(handle.connect(address))
            })
            .await?;
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> stdio::Result<Box<dyn AsyncMessageStream>> {
        let handle = self.handle()?;
        let address = self.destinations(resolver, &target).await?[0];
        Ok(Box::new(handle.open_udp(address).await?))
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
pub(super) fn test_active_connector(
    handle: StackHandle,
    carrier: Arc<crate::client_proxy_chain::ClientProxyChain>,
) -> Arc<dyn SocketConnector> {
    Arc::new(Connector {
        server: None,
        name: "demand".into(),
        active: Mutex::new(Some(ActiveEndpoint {
            handle,
            carrier: Some(carrier),
        })),
        addresses: vec!["10.0.0.2".parse().unwrap()],
        routes: vec!["0.0.0.0/0".parse().unwrap()],
    })
}

pub(super) struct PreparedEndpoint {
    routes: Option<crate::routing::live::Table>,
    config: WireguardDeviceConfig,
    backend: WireguardBackendPlan,
    peers: Vec<PreparedPeer>,
    connector: Arc<Connector>,
    global_limits: crate::config::GlobalLimits,
    outer_resolver: Arc<dyn Resolver>,
    workers: WorkerCount,
    clock: Arc<crate::clock::RuntimeClock>,
    egress: EgressSockets,
    resources: Arc<crate::resources::ResourceScope>,
}

impl Prepared {
    pub(crate) fn server_directory(&self) -> live::Directory {
        self.endpoints
            .iter()
            .filter_map(|endpoint| {
                let server = endpoint.connector.server.as_ref()?;
                Some((endpoint.config.id.clone(), server.clone()))
            })
            .collect()
    }

    pub(crate) async fn probe_echo(
        &self,
        address: IpAddr,
        timeout: std::time::Duration,
    ) -> stdio::Result<std::time::Duration> {
        let [endpoint] = self.endpoints.as_slice() else {
            return Err(stdio::ErrorKind::Unsupported.into());
        };
        endpoint.connector.echo(address, timeout).await
    }

    pub(super) async fn start_endpoints(
        &self,
        dns: &mut DnsRegistry,
        running: &mut Running,
    ) -> stdio::Result<()> {
        for endpoint in &self.endpoints {
            let runtime = endpoint.start(dns).await?;
            running.endpoints.push(runtime);
        }
        for probe in &self.echo_probes {
            running.echo_probes.push(probe.start().await?);
        }
        Ok(())
    }
}

pub(super) struct EndpointRuntime {
    bound: bool,
    connector: Arc<Connector>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for EndpointRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Running {
    pub(super) async fn stop_endpoints(&mut self) {
        self.echo_probes.clear();
        for endpoint in &self.endpoints {
            endpoint.cancel.cancel();
        }
        for mut endpoint in self.endpoints.drain(..) {
            let _ = (&mut endpoint.task).await;
        }
    }
}

impl PreparedEndpoint {
    pub(super) fn is_inbound(&self) -> bool {
        self.config.inbound.is_some()
    }

    fn transport(&self) -> ClientTransportFactory<'_> {
        ClientTransportFactory::new(&self.resources, self.workers, &self.clock, &self.egress)
    }

    #[cfg(all(test, feature = "wireguard"))]
    fn peers_for_socket(
        &self,
        local: Option<SocketAddr>,
    ) -> stdio::Result<Vec<super::PeerSettings>> {
        self.peers
            .iter()
            .map(|peer| peer.for_socket(local))
            .collect()
    }

    fn build_outer_chain(
        &self,
    ) -> stdio::Result<Option<Arc<crate::client_proxy_chain::ClientProxyChain>>> {
        build_outer_chain(
            &self.config,
            self.outer_resolver.clone(),
            self.global_limits,
            &self.transport(),
        )
    }
}
