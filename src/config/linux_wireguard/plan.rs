use ipnetwork::IpNetwork;
use serde::Serialize;
use std::{collections::BTreeSet, io, net::SocketAddr};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, WireguardKey, invalid},
};

use super::{
    LinuxWireguardConfig, LinuxWireguardInitialState, LinuxWireguardInterfaceConfig,
    LinuxWireguardPacketBridge, LinuxWireguardRole, LinuxWireguardUnderlayRoute, Protocol,
};

use super::{LinuxWireguardLocalRoute, LinuxWireguardLocalSource};
use bridge::{
    bridge_tun, has_bridge_return_route, validate_packet_bridge, validate_packet_tun_sources,
};
use interface::compile_interface;
use routing::{compile_sources, protected_routes, validate_generation};

mod bridge;
mod interface;
mod routing;
#[cfg(feature = "amneziawg")]
#[derive(Clone)]
pub(crate) struct AmneziaProfile {
    pub(crate) settings: crate::config::amnezia::NativeAwgProfile,
    pub(crate) protection: Option<zeroize::Zeroizing<[u8; 32]>>,
}

const MAX_PREFIXES: usize = 256;

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Scope {
    pub(crate) device_name: String,
    pub(crate) device_alias: String,
    pub(crate) backend: WireguardBackendPolicy,
    pub(crate) protocol: Protocol,
    pub(crate) initial_state: LinuxWireguardInitialState,
    pub(crate) listen_port: u16,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNetwork>,
    pub(crate) routes: Vec<IpNetwork>,
    pub(crate) underlay_device: String,
    pub(crate) underlay_routes: Vec<LinuxWireguardUnderlayRoute>,
    #[serde(flatten)]
    pub(crate) routing: RoutingScope,
    pub(crate) role: LinuxWireguardRole,
    pub(crate) forwarding: bool,
    pub(crate) underlay_mark: u32,
    pub(crate) underlay_table: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RoutingScope {
    pub(crate) protected_table: u32,
    pub(crate) protected_routes: Vec<ProtectedRoute>,
    pub(crate) source_routes: Vec<SourceRoute>,
    pub(crate) local_source_devices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) packet_bridge: Option<LinuxWireguardPacketBridge>,
}
impl Scope {
    pub(crate) fn bridge_return_sites<'a>(
        &'a self,
        bridge: &'a str,
        ipv4: bool,
    ) -> impl Iterator<Item = IpNetwork> + 'a {
        self.routing.source_routes.iter().filter_map(move |source| {
            (source.device_name != bridge
                && source.prefix.prefix() != 0
                && source.prefix.is_ipv4() == ipv4
                && has_bridge_return_route(self, source, source.prefix))
            .then_some(source.prefix)
        })
    }
}

#[derive(Clone)]
pub(crate) struct Peer {
    pub(crate) public_key: WireguardKey,
    pub(crate) preshared_key: Option<WireguardKey>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) keepalive: u32,
    pub(crate) allowed_ips: Vec<IpNetwork>,
}

#[derive(Clone)]
pub(crate) struct LinuxWireguardInterfacePlan {
    pub(crate) scope: Scope,
    pub(crate) private_key: WireguardKey,
    pub(crate) public_key: WireguardKey,
    pub(crate) peers: Vec<Peer>,
    #[cfg(feature = "amneziawg")]
    pub(crate) amnezia: Option<AmneziaProfile>,
}

impl LinuxWireguardInterfacePlan {
    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.private_key.0 == other.private_key.0
            && self.peers.len() == other.peers.len()
            && self.peers.iter().zip(&other.peers).all(|(a, b)| {
                a.public_key.0 == b.public_key.0
                    && a.preshared_key.as_ref().map(|key| &key.0)
                        == b.preshared_key.as_ref().map(|key| &key.0)
                    && a.endpoint == b.endpoint
                    && a.keepalive == b.keepalive
                    && a.allowed_ips == b.allowed_ips
            })
            && self.same_profile(other)
    }

    fn same_profile(&self, _other: &Self) -> bool {
        #[cfg(feature = "amneziawg")]
        return match (&self.amnezia, &_other.amnezia) {
            (Some(current), Some(proposed)) => {
                current.settings == proposed.settings
                    && current.protection.as_deref() == proposed.protection.as_deref()
            }
            (None, None) => true,
            _ => false,
        };
        #[cfg(not(feature = "amneziawg"))]
        true
    }

    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        if device
            .listen
            .is_some_and(|listen| listen.port() == self.scope.listen_port)
        {
            return Err(invalid(
                "Linux WireGuard listen port conflicts with a portable endpoint",
            ));
        }
        if self.shares_peer(device) {
            return Err(invalid(
                "Linux WireGuard peer identity conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
    fn shares_peer(&self, device: &WireguardDeviceConfig) -> bool {
        let public = PublicKey::from(&StaticSecret::from(device.private_key.0));
        public.as_bytes() == &self.public_key.0
            && device.peers.iter().any(|peer| {
                self.peers
                    .iter()
                    .any(|native| native.public_key.0 == peer.public_key.0)
            })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ProtectedRoute {
    pub(crate) prefix: IpNetwork,
    pub(crate) device_name: String,
    pub(crate) gateway: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) output_only: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SourceRoute {
    pub(crate) prefix: IpNetwork,
    pub(crate) device_name: String,
}

#[derive(Clone)]
pub(crate) struct LinuxWireguardPlan {
    pub(crate) interfaces: Vec<LinuxWireguardInterfacePlan>,
}

impl LinuxWireguardPlan {
    pub(crate) fn packet_bridge_name(&self) -> Option<&str> {
        self.interfaces[0]
            .scope
            .routing
            .packet_bridge
            .as_ref()
            .map(|bridge| bridge.device_name.as_str())
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn transport_routes_to_bridge(&self, address: std::net::IpAddr) -> bool {
        let scope = &self.interfaces[0].scope;
        let Some(bridge) = &scope.routing.packet_bridge else {
            return false;
        };
        if address.is_loopback() {
            return false;
        }
        scope
            .routing
            .protected_routes
            .iter()
            .filter(|route| route.prefix.contains(address))
            .max_by_key(|route| route.prefix.prefix())
            .is_some_and(|route| {
                route.prefix.prefix() == 0 && route.device_name == bridge.device_name
            })
    }

    pub(crate) fn bind_packet_bridge(
        &self,
        configs: &mut [crate::config::ResolvedConfig],
    ) -> io::Result<()> {
        let scope = &self.interfaces[0].scope;
        let Some(bridge) = &scope.routing.packet_bridge else {
            return Ok(());
        };
        let tun = bridge_tun(configs, bridge)?;
        validate_packet_tun_sources(scope, &bridge.device_name, &tun.source_prefixes)?;
        tun.linux_packet_bridge = true;
        Ok(())
    }

    pub(crate) fn same_settings(&self, other: &Self) -> bool {
        self.interfaces.len() == other.interfaces.len()
            && self
                .interfaces
                .iter()
                .zip(&other.interfaces)
                .all(|(a, b)| a.same_settings(b))
    }
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        for interface in &self.interfaces {
            interface.check_flow(device)?;
        }
        Ok(())
    }
}

pub(crate) fn compile(
    mut source: LinuxWireguardConfig,
    limits: GlobalLimits,
) -> io::Result<LinuxWireguardPlan> {
    check_limits(limits)?;
    validate_config(&source)?;
    source
        .interfaces
        .sort_by(|a, b| a.device_name.cmp(&b.device_name));
    let routes = protected_routes(&source)?;
    let mut interfaces = source
        .interfaces
        .into_iter()
        .map(|i| compile_interface(i, source.protected_table, &routes))
        .collect::<io::Result<Vec<_>>>()?;
    let (source_routes, local_source_devices) = compile_sources(source.local_sources, &interfaces)?;
    for interface in &mut interfaces {
        interface.scope.routing.source_routes = source_routes.clone();
        interface.scope.routing.local_source_devices = local_source_devices.clone();
        interface.scope.routing.packet_bridge = source.packet_bridge.clone();
    }
    validate_generation(&interfaces, source.protected_table)?;
    validate_packet_bridge(&interfaces)?;
    Ok(LinuxWireguardPlan { interfaces })
}

fn check_limits(limits: GlobalLimits) -> io::Result<()> {
    if [
        limits.max_connections,
        limits.max_connections_per_ip,
        limits.max_streams,
        limits.max_streams_per_connection,
        limits.max_udp_destinations,
    ]
    .into_iter()
    .any(|value| value.is_some())
    {
        return Err(invalid(
            "Linux WireGuard does not support global flow admission limits",
        ));
    }
    Ok(())
}
fn validate_config(source: &LinuxWireguardConfig) -> io::Result<()> {
    if source.interfaces.is_empty()
        || source.interfaces.len() > 16
        || source.local_routes.len() > MAX_PREFIXES
        || source.local_sources.len() > MAX_PREFIXES
        || matches!(source.protected_table, 0 | 253..=255)
    {
        return Err(invalid(
            "Linux WireGuard requires bounded interfaces and a private protected table",
        ));
    }
    Ok(())
}

fn valid_link_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn canonical_network(prefix: IpNetwork) -> io::Result<IpNetwork> {
    if prefix.ip().to_canonical() != prefix.ip() {
        return Err(invalid(
            "Linux WireGuard requires non-wildcard canonical prefixes",
        ));
    }
    IpNetwork::new(prefix.network(), prefix.prefix())
        .map_err(|_| invalid("invalid Linux WireGuard network prefix"))
}

pub(super) fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

fn contains(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

pub(crate) fn valid_endpoint(endpoint: SocketAddr, routes: &[LinuxWireguardUnderlayRoute]) -> bool {
    endpoint.port() != 0
        && endpoint.ip().to_canonical() == endpoint.ip()
        && is_unicast_ip(endpoint.ip())
        && !matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        && routes.iter().any(|r| r.prefix.contains(endpoint.ip()))
}
fn validate_gateway(prefix: IpNetwork, gateway: Option<std::net::IpAddr>) -> io::Result<()> {
    if gateway.is_some_and(|g| {
        g.is_ipv4() != prefix.is_ipv4() || !is_unicast_ip(g) || g.to_canonical() != g
    }) {
        return Err(invalid("invalid native WireGuard route gateway"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
