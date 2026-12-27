use super::*;
#[cfg(any(unix, windows))]
use ipnetwork::IpNetwork;
#[cfg(any(unix, windows))]
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) struct DeviceValidation<'a> {
    pub(super) amnezia: Option<&'a AmneziaConfig>,
    pub(super) backend: WireguardBackendPolicy,
    pub(super) role: Role,
    pub(super) private_key: &'a WireguardKey,
    pub(super) addresses: &'a [String],
    pub(super) peers: &'a [WireguardPeer],
    pub(super) listen: Option<SocketAddr>,
    pub(super) bind_interface: Option<&'a str>,
    pub(super) has_carrier: bool,
    pub(super) mtu: u16,
    pub(super) resource_limits: &'a PacketResourceLimits,
    pub(super) empty_rules: bool,
}
impl DeviceValidation<'_> {
    pub(super) fn validate_for(&self, traffic: Traffic) -> io::Result<WireguardBackendPlan> {
        if self.peers.is_empty()
            && (self.listen.is_none() || self.role != Role::Server || traffic != Traffic::TcpUdp)
        {
            return Err(invalid(
                "WireGuard requires peers except on direct flow servers",
            ));
        }
        self.validate_traffic_limits(traffic)?;
        let backend = resolve_backend_for(
            self.backend,
            self.amnezia,
            self.has_carrier,
            self.role,
            traffic,
        )?;
        self.validate_settings()?;
        Ok(backend)
    }

    fn validate_traffic_limits(&self, traffic: Traffic) -> io::Result<()> {
        if traffic == Traffic::RawIp
            && crate::config::raw_tun::has_flow_limits(
                self.resource_limits,
                default_resource_limits().tcp_buffer_size,
            )
        {
            return Err(invalid(
                "raw IP WireGuard does not accept flow resource controls",
            ));
        }
        Ok(())
    }

    pub(super) fn validate_settings(&self) -> io::Result<()> {
        if self.addresses.is_empty() {
            return Err(invalid("WireGuard requires local addresses"));
        }
        if !(1280..=1420).contains(&self.mtu) {
            return Err(invalid("WireGuard MTU must be between 1280 and 1420"));
        }
        device_limits(self.resource_limits).validate()?;
        self.validate_carrier()?;
        if self.empty_rules {
            return Err(invalid("WireGuard server requires nonempty explicit rules"));
        }
        self.validate_bind()?;
        #[cfg(any(unix, windows))]
        self.validate_networks()?;
        Ok(())
    }
    fn validate_carrier(&self) -> io::Result<()> {
        if !self.has_carrier {
            return Ok(());
        }
        if self.listen.is_some() || self.bind_interface.is_some() {
            return Err(invalid(
                "WireGuard peer_client_chain conflicts with listen and bind_interface",
            ));
        }
        if self.peers.iter().any(|peer| peer.endpoint.is_none()) {
            return Err(invalid(
                "WireGuard peer_client_chain requires an endpoint for every peer",
            ));
        }
        Ok(())
    }
    fn validate_bind(&self) -> io::Result<()> {
        #[cfg(not(any(
            windows,
            target_os = "linux",
            target_os = "android",
            target_os = "fuchsia"
        )))]
        if self.bind_interface.is_some() {
            return Err(invalid(
                "WireGuard bind_interface is unsupported on this platform",
            ));
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    fn validate_peer_network(&self, peer: &WireguardPeer) -> io::Result<()> {
        if peer.allowed_ips.is_empty() {
            return Err(invalid("WireGuard peer requires allowed_ips"));
        }
        if let Some(endpoint) = &peer.endpoint {
            validate_endpoint(endpoint, self.listen)?;
        }
        Ok(())
    }

    #[cfg(any(unix, windows))]
    fn validate_networks(&self) -> io::Result<()> {
        validate_addresses(self.addresses)?;
        let secret = StaticSecret::from(self.private_key.0);
        let own_key = PublicKey::from(&secret);
        let mut keys = HashSet::new();
        let mut ranges: Vec<(usize, IpNetwork)> = Vec::new();
        for (index, peer) in self.peers.iter().enumerate() {
            validate_peer_key(&secret, &own_key, &peer.public_key)?;
            if !keys.insert(peer.public_key.0) {
                return Err(invalid(
                    "WireGuard peer key is duplicated or equals the local public key",
                ));
            }
            self.validate_peer_network(peer)?;
            register_prefixes(peer, index, &mut ranges)?;
        }
        Ok(())
    }
}
#[cfg(any(unix, windows))]
fn validate_addresses(addresses: &[String]) -> io::Result<()> {
    use crate::address::is_unicast_ip;
    let mut families = HashSet::new();
    for address in addresses {
        let network: IpNetwork = address
            .parse()
            .map_err(|_| invalid("invalid WireGuard local CIDR"))?;
        if network.ip().to_canonical() != network.ip() {
            return Err(invalid(
                "WireGuard local addresses must not be IPv4-mapped IPv6",
            ));
        }
        if !families.insert(network.is_ipv4()) || !is_unicast_ip(network.ip()) {
            return Err(invalid(
                "WireGuard requires at most one unicast local address per family",
            ));
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
pub(crate) fn validate_peer_key(
    secret: &StaticSecret,
    own_key: &PublicKey,
    key: &WireguardKey,
) -> io::Result<()> {
    if !secret
        .diffie_hellman(&PublicKey::from(key.0))
        .was_contributory()
    {
        return Err(invalid("WireGuard peer key is non-contributory"));
    }
    if key.0 == *own_key.as_bytes() {
        return Err(invalid(
            "WireGuard peer key is duplicated or equals the local public key",
        ));
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn validate_endpoint(endpoint: &str, listen: Option<SocketAddr>) -> io::Result<()> {
    let location = crate::address::NetLocation::from_str(endpoint, None)
        .map_err(|_| invalid("invalid WireGuard peer endpoint"))?;
    if location.port() == 0 {
        return Err(invalid("WireGuard peer endpoint requires a nonzero port"));
    }
    if location
        .to_socket_addr_nonblocking()
        .is_some_and(|address| !can_reach_endpoint(listen, address))
    {
        return Err(invalid(
            "WireGuard peer endpoint is incompatible with the listen address",
        ));
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn register_prefixes(
    peer: &WireguardPeer,
    index: usize,
    ranges: &mut Vec<(usize, IpNetwork)>,
) -> io::Result<()> {
    for prefix in &peer.allowed_ips {
        let network: IpNetwork = prefix
            .parse()
            .map_err(|_| invalid("invalid WireGuard allowed_ips CIDR"))?;
        if ranges.iter().any(|(other, range)| {
            *other != index
                && (range.contains(network.network()) || network.contains(range.network()))
        }) {
            return Err(invalid("WireGuard allowed_ips overlap between peers"));
        }
        ranges.push((index, network));
    }
    Ok(())
}

impl WireguardDeviceConfig {
    #[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
    pub(crate) fn can_reach_endpoint(&self, endpoint: SocketAddr) -> bool {
        can_reach_endpoint(self.listen, endpoint)
    }

    pub fn limits(&self) -> PacketResourceLimits {
        device_limits(&self.resource_limits)
    }

    pub fn validate(&self) -> io::Result<()> {
        self.prepare_backend().map(|_| ())
    }

    pub(crate) fn prepare_backend(&self) -> io::Result<WireguardBackendPlan> {
        self.prepare_backend_for(self.traffic.requirement())
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn prepare_raw_backend(&self) -> io::Result<WireguardBackendPlan> {
        self.prepare_backend_for(Traffic::RawIp)
    }

    fn prepare_backend_for(&self, traffic: Traffic) -> io::Result<WireguardBackendPlan> {
        let plan = self.validation().validate_for(traffic)?;
        super::super::amnezia::validate_optional(self.amnezia.as_ref(), self.mtu)?;
        Ok(plan)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn validate_plain_native_settings(&self) -> io::Result<()> {
        if self.amnezia.is_some() {
            return Err(invalid(
                "native WireGuard settings require the plain WireGuard protocol",
            ));
        }
        self.validation().validate_settings()
    }

    fn validation(&self) -> DeviceValidation<'_> {
        let role = self.inbound.as_ref().map_or(Role::Client, |_| Role::Server);
        DeviceValidation {
            amnezia: self.amnezia.as_ref(),
            backend: self.backend,
            role,
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: self
                .inbound
                .as_ref()
                .is_some_and(|inbound| inbound.rules.is_empty()),
        }
    }
}
