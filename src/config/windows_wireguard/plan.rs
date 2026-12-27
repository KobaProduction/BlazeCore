use std::{io, net::SocketAddr};

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::address::is_unicast_ip;
use crate::config::{
    GlobalLimits,
    wireguard::{WireguardBackendPolicy, WireguardDeviceConfig, invalid},
};

use super::{WindowsWireguardConfig, WindowsWireguardInterfaceConfig, WindowsWireguardRole};

use super::{
    WindowsWireguardForwardRule as Rule, WindowsWireguardPacketBridge as Bridge,
    WindowsWireguardPeer,
};
use crate::config::wireguard::WireguardKey;
use forwarding::{
    canonical_forwarding, validate_bridge_sources, validate_forwarding, validate_packet_bridge,
};
use interface::compile_interfaces;
mod forwarding;
mod interface;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardInterfacePlan {
    pub(crate) role: WindowsWireguardRole,
    pub(crate) backend: WireguardBackendPolicy,
    pub(crate) adapter_name: String,
    pub(crate) adapter_guid: Uuid,
    pub(crate) underlay_guid: Uuid,
    pub(crate) underlay_prefix: IpNetwork,
    pub(crate) mtu: u16,
    pub(crate) addresses: Vec<IpNetwork>,
    pub(crate) routes: Vec<IpNetwork>,
    pub(crate) listen_port: u16,
    pub(crate) public_key: [u8; 32],
    pub(crate) peers: Vec<WindowsWireguardPeerPlan>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardPeerPlan {
    pub(crate) public_key: [u8; 32],
    pub(crate) endpoint: SocketAddr,
    pub(crate) allowed_ips: Vec<IpNetwork>,
    pub(crate) keepalive: u16,
}

impl WindowsWireguardInterfacePlan {
    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        let public = PublicKey::from(&StaticSecret::from(device.private_key.0));
        if device
            .listen
            .is_some_and(|listen| listen.port() == self.listen_port)
            || (public.as_bytes() == &self.public_key
                && device.peers.iter().any(|peer| {
                    self.peers
                        .iter()
                        .any(|native| peer.public_key.0 == native.public_key)
                }))
        {
            return Err(invalid(
                "Windows WireGuardNT conflicts with a portable endpoint",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowsWireguardPlan {
    pub(crate) interfaces: Vec<WindowsWireguardInterfacePlan>,
    pub(crate) forwarding: Vec<super::WindowsWireguardForwardRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) packet_bridge: Option<super::WindowsWireguardPacketBridge>,
}
impl WindowsWireguardPlan {
    pub(crate) fn bind_packet_bridge(
        &self,
        configs: &mut [crate::config::ResolvedConfig],
    ) -> io::Result<()> {
        let Some(bridge) = &self.packet_bridge else {
            return Ok(());
        };
        let tun = bridge_tun(configs, bridge)?;
        validate_bridge_sources(&self.forwarding, &bridge.adapter_guid, &tun.source_prefixes)?;
        tun.windows_packet_bridge = Some(guid(&bridge.adapter_guid)?);
        Ok(())
    }

    pub(crate) fn check_flow(&self, device: &WireguardDeviceConfig) -> io::Result<()> {
        for interface in &self.interfaces {
            interface.check_flow(device)?;
        }
        Ok(())
    }
}
fn bridge_tun<'a>(
    configs: &'a mut [crate::config::ResolvedConfig],
    bridge: &Bridge,
) -> io::Result<&'a mut crate::config::resolved::ResolvedTunConfig> {
    use crate::config::{ResolvedConfig, tun::TunStack};
    let mut matches = configs.iter_mut().filter_map(|config| {
        let ResolvedConfig::TunServer(tun) = config else {
            return None;
        };
        (tun.device_name.as_ref() == Some(&bridge.device_name)).then_some(tun)
    });
    let tun = matches
        .next()
        .ok_or_else(|| invalid("WireGuardNT packet bridge requires a matching raw IP TUN"))?;
    if matches.next().is_some()
        || tun.stack != TunStack::RawIp
        || tun.auto_route
        || tun.mtu != bridge.mtu
    {
        return Err(invalid(
            "WireGuardNT packet bridge requires one unmanaged raw IP TUN at the declared MTU",
        ));
    }
    Ok(tun)
}

pub(crate) fn compile(
    mut config: WindowsWireguardConfig,
    limits: GlobalLimits,
) -> io::Result<WindowsWireguardPlan> {
    let interfaces = compile_interfaces(config.interfaces, limits)?;
    canonical_forwarding(&mut config.forwarding)?;
    if let Some(bridge) = &mut config.packet_bridge {
        validate_packet_bridge(bridge, &config.forwarding, &interfaces)?;
    }
    let bridge = config
        .packet_bridge
        .as_ref()
        .map(|bridge| bridge.adapter_guid.as_str());
    validate_forwarding(&config.forwarding, &interfaces, bridge)?;
    Ok(WindowsWireguardPlan {
        interfaces,
        forwarding: config.forwarding,
        packet_bridge: config.packet_bridge,
    })
}

fn guid(value: &str) -> io::Result<Uuid> {
    Uuid::parse_str(value)
        .ok()
        .filter(|guid| !guid.is_nil())
        .ok_or_else(|| invalid("invalid Windows WireGuardNT interface GUID"))
}

fn canonical(prefix: IpNetwork) -> bool {
    prefix.ip() == prefix.network() && prefix.ip().to_canonical() == prefix.ip()
}

fn contains(outer: IpNetwork, inner: IpNetwork) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

impl WindowsWireguardPlan {
    pub(crate) fn validate_ipc(self) -> io::Result<Self> {
        let config = WindowsWireguardConfig {
            interfaces: self
                .interfaces
                .iter()
                .map(WindowsWireguardInterfaceConfig::from)
                .collect(),
            forwarding: self.forwarding.clone(),
            packet_bridge: self.packet_bridge.clone(),
        };
        let canonical = compile(config, GlobalLimits::default())?;
        if canonical != self {
            return Err(invalid("noncanonical WireGuardNT IPC plan"));
        }
        Ok(canonical)
    }
}

impl From<&WindowsWireguardInterfacePlan> for WindowsWireguardInterfaceConfig {
    fn from(i: &WindowsWireguardInterfacePlan) -> Self {
        Self {
            role: i.role,
            backend: i.backend,
            adapter_name: i.adapter_name.clone(),
            adapter_guid: i.adapter_guid.to_string(),
            underlay_guid: i.underlay_guid.to_string(),
            underlay_prefix: i.underlay_prefix,
            mtu: i.mtu,
            addresses: i.addresses.clone(),
            routes: i.routes.clone(),
            listen_port: i.listen_port,
            public_key: WireguardKey(i.public_key),
            peers: i.peers.iter().map(WindowsWireguardPeer::from).collect(),
        }
    }
}
impl From<&WindowsWireguardPeerPlan> for WindowsWireguardPeer {
    fn from(p: &WindowsWireguardPeerPlan) -> Self {
        Self {
            public_key: WireguardKey(p.public_key),
            endpoint: Some(p.endpoint.to_string()),
            allowed_ips: p.allowed_ips.clone(),
            persistent_keepalive: p.keepalive,
        }
    }
}

#[cfg(test)]
mod tests;
