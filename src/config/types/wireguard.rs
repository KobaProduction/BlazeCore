use crate::config::resolved::{
    ResolvedClientChain, ResolvedDnsConfig, ResolvedRuleConfig, ResolvedServerConfig,
    ResolvedWireguardClientConfig, ResolvedWireguardServerConfig,
};
#[cfg(any(unix, windows))]
use std::collections::HashSet;
use std::{fmt, io, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD};
use blazecore_domain::data_plane::{
    self, Candidate, Candidates, Capabilities, Carrier, Plane, Policy, Requirements, Role, Traffic,
    TunnelProtocol, Unavailable,
};
use serde::{Deserialize, Serialize};

use super::{ClientChain, amnezia::AmneziaConfig};
use crate::{option_util::NoneOrSome, resources::PacketResourceLimits};
mod backend;
mod validation;
#[cfg(all(
    any(unix, windows),
    not(all(feature = "wireguard", feature = "amneziawg"))
))]
pub(crate) use backend::backend_unavailable;
use backend::resolve_backend_for;
pub(crate) use backend::{backend_rejection_reason, resolve_backend};
use validation::DeviceValidation;
#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux")),
    any(feature = "wireguard", feature = "amneziawg")
))]
pub(crate) use validation::validate_peer_key;

#[derive(Clone, PartialEq, Eq)]
pub struct WireguardKey(pub [u8; 32]);

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for WireguardKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for WireguardKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Parses through Value to keep rejected key material out of deserialization errors.
        let value = serde_json::Value::deserialize(deserializer)?;
        let bytes = value.as_str().and_then(|text| STANDARD.decode(text).ok());
        bytes
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or_else(|| {
                serde::de::Error::custom("WireGuard key must be a base64-encoded 32-byte value")
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireguardInbound {
    #[serde(skip)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub sniff: bool,
    pub rules: NoneOrSome<ResolvedRuleConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<ResolvedDnsConfig>,
}

/// Selects transport-flow proxying or address-preserving IP packet routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireguardTraffic {
    #[default]
    TcpUdp,
    RawIp,
}

impl WireguardTraffic {
    fn is_flow(&self) -> bool {
        *self == Self::TcpUdp
    }
    fn requirement(self) -> Traffic {
        match self {
            Self::TcpUdp => Traffic::TcpUdp,
            Self::RawIp => Traffic::RawIp,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireguardBackendPolicy {
    #[default]
    Auto,
    PreferUserspace,
    RequireUserspace,
    PreferNative,
    RequireNative,
}

impl WireguardBackendPolicy {
    fn is_auto(&self) -> bool {
        *self == Self::Auto
    }

    fn selection_policy(self) -> Policy {
        match self {
            Self::Auto => Policy::Auto,
            Self::PreferUserspace => Policy::Prefer(Plane::Userspace),
            Self::RequireUserspace => Policy::Require(Plane::Userspace),
            Self::PreferNative => Policy::Prefer(Plane::Native),
            Self::RequireNative => Policy::Require(Plane::Native),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireguardProvider {
    GotaTun,
    AwgTun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WireguardBackendPlan {
    pub(crate) provider: WireguardProvider,
    pub(crate) fallback_from: Option<data_plane::Rejection>,
}

/// A validated device, private to one configuration generation.
#[derive(Debug, Clone, Serialize)]
pub struct WireguardDeviceConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "WireguardTraffic::is_flow")]
    pub traffic: WireguardTraffic,
    #[serde(skip_serializing_if = "WireguardBackendPolicy::is_auto")]
    pub backend: WireguardBackendPolicy,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<ResolvedClientChain>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<WireguardInbound>,
    #[serde(default)]
    pub resource_limits: PacketResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<AmneziaConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardClientRecord<C> {
    #[serde(default, skip_serializing_if = "WireguardTraffic::is_flow")]
    pub traffic: WireguardTraffic,
    #[serde(default, skip_serializing_if = "WireguardBackendPolicy::is_auto")]
    pub backend: WireguardBackendPolicy,
    pub private_key: WireguardKey,
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    pub addresses: Vec<String>,
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: PacketResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
    #[serde(
        default,
        deserialize_with = "super::amnezia::deserialize_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub amnezia: Option<AmneziaConfig>,
}

pub type WireguardClientConfig = WireguardClientRecord<ClientChain>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardServerRecord<C> {
    #[serde(default, skip_serializing_if = "WireguardTraffic::is_flow")]
    pub traffic: WireguardTraffic,
    #[serde(default, skip_serializing_if = "WireguardBackendPolicy::is_auto")]
    pub backend: WireguardBackendPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_name: Option<String>,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: PacketResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
    #[serde(
        default,
        deserialize_with = "super::amnezia::deserialize_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub amnezia: Option<AmneziaConfig>,
}

pub type WireguardServerConfig = WireguardServerRecord<ClientChain>;

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".into(), "::/0".into()]
}

fn default_resource_limits() -> PacketResourceLimits {
    PacketResourceLimits {
        tcp_buffer_size: 32 * 1024,
        ..Default::default()
    }
}

fn deserialize_resource_limits<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<PacketResourceLimits, D::Error> {
    // Preserves WireGuard's buffer default when only other limits are specified.
    let mut limits = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    limits
        .entry("tcp_buffer_size".to_owned())
        .or_insert_with(|| default_resource_limits().tcp_buffer_size.into());
    PacketResourceLimits::deserialize(serde_json::Value::Object(limits))
        .map_err(serde::de::Error::custom)
}

impl<C> WireguardClientRecord<C> {
    fn peer(&self, address: &crate::address::NetLocation) -> WireguardPeer {
        WireguardPeer {
            public_key: self.public_key.clone(),
            pre_shared_key: self.pre_shared_key.clone(),
            endpoint: Some(address.to_string()),
            allowed_ips: self.allowed_ips.clone(),
            persistent_keepalive: self.persistent_keepalive,
        }
    }
}

impl ResolvedWireguardClientConfig {
    pub(crate) fn device(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<String>,
    ) -> WireguardDeviceConfig {
        WireguardDeviceConfig {
            id: self.endpoint_id.clone(),
            traffic: self.traffic,
            backend: self.backend,
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: vec![self.peer(address)],
            listen: None,
            bind_interface,
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: self.mtu,
            inbound: None,
            resource_limits: self.resource_limits.clone(),
            amnezia: self.amnezia.clone(),
        }
    }
}

impl<C> WireguardServerRecord<C> {
    #[cfg(any(unix, windows))]
    pub(crate) fn server_id(&self) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        if let Some(name) = self
            .wireguard_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            format!("server:name:{}", URL_SAFE_NO_PAD.encode(name))
        } else {
            use x25519_dalek::{PublicKey, StaticSecret};

            let public_key = PublicKey::from(&StaticSecret::from(self.private_key.0));
            format!(
                "server:key:{}",
                URL_SAFE_NO_PAD.encode(public_key.as_bytes())
            )
        }
    }

    fn listen(&self, bind: &super::BindLocation) -> io::Result<Option<SocketAddr>> {
        let listen = match bind {
            super::BindLocation::Unspecified {} if self.peer_client_chain.is_some() => None,
            super::BindLocation::Address(addresses) if addresses.iter().count() == 1 => {
                let address = addresses.iter().next().unwrap();
                let listen = address
                    .literal_socket_addr()
                    .filter(|address| address.port() != 0)
                    .ok_or_else(|| {
                        invalid("WireGuard server requires one nonzero literal UDP listen address")
                    })?;
                Some(listen)
            }
            _ => {
                return Err(invalid(
                    "WireGuard server requires one literal UDP listen address, or peer_client_chain without an address",
                ));
            }
        };
        self.validate_keepalive()?;
        Ok(listen)
    }
    fn validate_keepalive(&self) -> io::Result<()> {
        if self.peer_client_chain.is_some()
            && self.peers.iter().any(|peer| peer.persistent_keepalive == 0)
        {
            return Err(invalid(
                "WireGuard server peer_client_chain requires persistent_keepalive for every peer",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_device(
        &self,
        bind: &super::BindLocation,
        rules_empty: bool,
    ) -> io::Result<()> {
        DeviceValidation {
            amnezia: self.amnezia.as_ref(),
            backend: self.backend,
            role: Role::Server,
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen(bind)?,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: rules_empty,
        }
        .validate_for(self.traffic.requirement())?;
        super::amnezia::validate_optional(self.amnezia.as_ref(), self.mtu)
    }
}

impl ResolvedWireguardServerConfig {
    pub(crate) fn device(
        &self,
        server: &ResolvedServerConfig,
    ) -> io::Result<WireguardDeviceConfig> {
        let listen = self.listen(&server.bind_location)?;
        Ok(WireguardDeviceConfig {
            id: String::new(),
            traffic: self.traffic,
            backend: self.backend,
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: self.peers.clone(),
            listen,
            bind_interface: self.bind_interface.clone(),
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: self.mtu,
            inbound: Some(inbound(server)),
            resource_limits: self.resource_limits.clone(),
            amnezia: self.amnezia.clone(),
        })
    }
}

fn inbound(server: &ResolvedServerConfig) -> WireguardInbound {
    WireguardInbound {
        name: server.name.clone(),
        sniff: server.sniff,
        rules: server.rules.clone(),
        dns: server.dns.clone(),
    }
}

fn default_mtu() -> u16 {
    1408
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
pub(crate) fn flow_stack_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "WireGuard and AmneziaWG flow routing requires the flow-stack Cargo feature",
    )
}

#[cfg(any(unix, windows))]
fn can_reach_endpoint(listen: Option<SocketAddr>, endpoint: SocketAddr) -> bool {
    listen.is_none_or(|listen| {
        let listen_ip = listen.ip().to_canonical();
        let endpoint_ip = endpoint.ip().to_canonical();
        listen_ip.is_ipv4() == endpoint_ip.is_ipv4()
            || listen_ip.is_ipv6() && listen_ip.is_unspecified()
    })
}

pub(crate) fn device_limits(resource_limits: &PacketResourceLimits) -> PacketResourceLimits {
    let mut limits = resource_limits.clone();
    limits.tcp_memory_bytes.get_or_insert(32 * 1024 * 1024);
    limits.max_tcp_connections.get_or_insert(256);
    limits.max_udp_sessions.get_or_insert(1024);
    limits.max_udp_destinations.get_or_insert(4096);
    limits.max_udp_destinations_per_session.get_or_insert(64);
    limits.max_udp_queued_bytes.get_or_insert(8 * 1024 * 1024);
    limits
}

impl<C> WireguardClientRecord<C> {
    pub(crate) fn validate_device_with_carrier(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<&str>,
        has_carrier: bool,
    ) -> io::Result<()> {
        let peer = self.peer(address);
        DeviceValidation {
            amnezia: self.amnezia.as_ref(),
            backend: self.backend,
            role: Role::Client,
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &[peer],
            listen: None,
            bind_interface,
            has_carrier,
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: false,
        }
        .validate_for(self.traffic.requirement())?;
        super::amnezia::validate_optional(self.amnezia.as_ref(), self.mtu)
    }
}

#[cfg(test)]
mod tests;
