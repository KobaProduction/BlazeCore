//! Shared endpoint preparation for flow and packet tunnel consumers.

use super::{PeerSettings, canonical_socket_addr, detour, io::Factory, peer_refresh::PeerRefresh};
use crate::{
    address::NetLocation,
    atomic::AtomicU64,
    client_proxy_chain::ClientProxyChain,
    config::{
        GlobalLimits,
        wireguard::{WireguardDeviceConfig, WireguardPeer},
    },
    resolver::{Resolver, resolve_addresses},
    tcp::chain_builder::ClientTransportFactory,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::oneshot;

#[derive(Clone)]
pub(super) struct PreparedPeer {
    pub(super) config: PeerSettings,
    pub(super) endpoints: Vec<SocketAddr>,
}

pub(super) fn build_outer_chain(
    config: &WireguardDeviceConfig,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<Option<Arc<ClientProxyChain>>> {
    let Some(carrier) = &config.peer_client_chain else {
        return Ok(None);
    };
    let chain = transport.build_chain(carrier.hops.clone(), resolver, limits)?;
    if !chain.supports_udp() {
        return Err(crate::config::wireguard::invalid(format!(
            "WireGuard endpoint {} peer_client_chain does not support UDP",
            config.id,
        )));
    }
    Ok(Some(Arc::new(chain)))
}

pub(super) struct OuterUdp {
    pub(super) factory: Factory,
    pub(super) released: oneshot::Receiver<()>,
    pub(super) peers: Vec<PeerSettings>,
    pub(super) refresh: Option<PeerRefresh>,
}

pub(super) struct OuterRoute<'a> {
    pub(super) config: &'a WireguardDeviceConfig,
    pub(super) peers: &'a [PreparedPeer],
}
impl OuterRoute<'_> {
    pub(super) fn open(
        &self,
        carrier: Option<Arc<ClientProxyChain>>,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        drops: Arc<AtomicU64>,
    ) -> io::Result<OuterUdp> {
        if let Some(chain) = carrier {
            let settings = detour::Settings {
                name: self.config.id.clone(),
                chain,
                resolver,
                drops,
                network: transport.resources().network_revision().clone(),
            };
            return self.detoured(settings);
        }
        self.direct(resolver, transport, drops)
    }
    fn settings(&self, local: Option<SocketAddr>) -> io::Result<Vec<PeerSettings>> {
        self.peers
            .iter()
            .map(|peer| peer.for_socket(local))
            .collect()
    }
    fn detoured(&self, settings: detour::Settings) -> io::Result<OuterUdp> {
        let peers = self.settings(None)?;
        let targets = detour_targets(&peers)?;
        let (sender, receiver, released) = detour::start(settings, targets.into_iter());
        log::info!(
            "WireGuard endpoint {} using peer_client_chain",
            self.config.id
        );
        Ok(OuterUdp {
            factory: Factory::detour(sender, receiver),
            released,
            peers,
            refresh: None,
        })
    }
    fn direct(
        &self,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        drops: Arc<AtomicU64>,
    ) -> io::Result<OuterUdp> {
        let config = self.config;
        let (factory, released, local) = Factory::new(
            config.listen,
            config.bind_interface.clone(),
            drops,
            transport.egress(),
        )?;
        log::info!("WireGuard endpoint {} listening on {local}", config.id);
        let peers = self.settings(Some(local))?;
        let refresh = self.refresh(&peers, local, resolver, transport);
        Ok(OuterUdp {
            factory,
            released,
            peers,
            refresh,
        })
    }
    fn refresh(
        &self,
        peers: &[PeerSettings],
        local: SocketAddr,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
    ) -> Option<PeerRefresh> {
        if transport.egress().requires_protection() {
            PeerRefresh::new(
                self.config,
                peers,
                local,
                resolver,
                transport.resources().network_revision().clone(),
            )
        } else {
            None
        }
    }
}
fn detour_targets(peers: &[PeerSettings]) -> io::Result<Vec<SocketAddr>> {
    peers
        .iter()
        .map(|peer| {
            peer.endpoint.ok_or_else(|| {
                crate::config::wireguard::invalid(
                    "WireGuard peer_client_chain requires an endpoint for every peer",
                )
            })
        })
        .collect()
}
async fn resolve_peer(
    config: &WireguardDeviceConfig,
    endpoint: &str,
    resolver: &Arc<dyn Resolver>,
) -> io::Result<Vec<SocketAddr>> {
    let address = NetLocation::from_str(endpoint, None)?;
    let addresses = tokio::time::timeout(
        Duration::from_secs(10),
        resolve_addresses(resolver, &address),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard endpoint DNS timed out"))??;
    let endpoints: Vec<_> = addresses
        .into_iter()
        .map(canonical_socket_addr)
        .filter(|address| config.can_reach_endpoint(*address))
        .collect();
    if endpoints.is_empty() {
        return Err(no_endpoint());
    }
    Ok(endpoints)
}
fn no_endpoint() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "WireGuard peer has no compatible endpoint",
    )
}
#[cfg(any(target_os = "linux", windows))]
fn bridge_route_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "WireGuard peer has no transport endpoint with a route outside the packet bridge",
    )
}
fn peer_prefixes(peer: &WireguardPeer) -> io::Result<Vec<ipnetwork::IpNetwork>> {
    peer.allowed_ips
        .iter()
        .map(|prefix| prefix.parse().map_err(io::Error::other))
        .collect()
}
impl PreparedPeer {
    pub(super) async fn resolve(
        config: &WireguardDeviceConfig,
        peer: &WireguardPeer,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        let allowed_ips = peer_prefixes(peer)?;
        let endpoints = if let Some(endpoint) = &peer.endpoint {
            resolve_peer(config, endpoint, resolver).await?
        } else {
            Vec::new()
        };
        Ok(Self {
            config: PeerSettings {
                meter: None,
                public_key: peer.public_key.clone(),
                preshared_key: peer.pre_shared_key.clone(),
                allowed_ips,
                endpoint: None,
                keepalive: (peer.persistent_keepalive != 0).then_some(peer.persistent_keepalive),
            },
            endpoints,
        })
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn retain_transport_endpoints(
        &mut self,
        routes_to_bridge: impl Fn(std::net::IpAddr) -> io::Result<bool>,
    ) -> io::Result<()> {
        if self.endpoints.is_empty() {
            return Ok(());
        }
        let mut lookup_failure = None;
        self.endpoints
            .retain(|address| match routes_to_bridge(address.ip()) {
                Ok(routes_to_bridge) => !routes_to_bridge,
                Err(error) => {
                    lookup_failure.get_or_insert(error);
                    false
                }
            });
        if self.endpoints.is_empty() {
            return Err(lookup_failure.unwrap_or_else(bridge_route_error));
        }
        Ok(())
    }

    pub(super) fn for_socket(&self, local: Option<SocketAddr>) -> io::Result<PeerSettings> {
        let mut peer = self.config.clone();
        if !self.endpoints.is_empty() {
            peer.endpoint = Some(
                self.endpoints
                    .iter()
                    .copied()
                    .find(|address| local.is_none_or(|local| local.is_ipv6() || address.is_ipv4()))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "WireGuard peer has no endpoint compatible with the bound socket",
                        )
                    })?,
            );
        }
        Ok(peer)
    }
}
