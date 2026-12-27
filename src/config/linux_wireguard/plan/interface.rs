use super::*;
use crate::config::wireguard::WireguardPeer;

pub(super) fn compile_interface(
    mut source: LinuxWireguardInterfaceConfig,
    protected_table: u32,
    protected_routes: &[ProtectedRoute],
) -> io::Result<LinuxWireguardInterfacePlan> {
    validate_owner(&source)?;
    let peers = prepare_peers(&mut source)?;
    let protocol = protocol(&source)?;
    #[cfg(feature = "amneziawg")]
    let amnezia = compile_amnezia(&source)?;
    let public_key =
        WireguardKey(PublicKey::from(&StaticSecret::from(source.private_key.0)).to_bytes());
    let routing = routing_scope(protected_table, protected_routes);
    let (scope, private_key) = build_scope(source, protocol, routing);
    Ok(LinuxWireguardInterfacePlan {
        scope,
        private_key,
        public_key,
        peers,
        #[cfg(feature = "amneziawg")]
        amnezia,
    })
}

fn routing_scope(protected_table: u32, protected_routes: &[ProtectedRoute]) -> RoutingScope {
    RoutingScope {
        protected_table,
        protected_routes: protected_routes.to_vec(),
        source_routes: Vec::new(),
        local_source_devices: Vec::new(),
        packet_bridge: None,
    }
}

fn build_scope(
    source: LinuxWireguardInterfaceConfig,
    protocol: Protocol,
    routing: RoutingScope,
) -> (Scope, WireguardKey) {
    let forwarding = needs_forwarding(&source, &routing);
    let scope = Scope {
        device_name: source.device_name,
        device_alias: source.device_alias,
        backend: source.backend,
        protocol,
        initial_state: source.initial_state,
        listen_port: source.listen_port,
        mtu: source.mtu,
        addresses: source.addresses,
        routes: source.routes,
        underlay_device: source.underlay_device,
        underlay_routes: source.underlay_routes,
        routing,
        role: source.role,
        forwarding,
        underlay_mark: source.underlay_mark,
        underlay_table: source.underlay_table,
    };
    (scope, source.private_key)
}

fn needs_forwarding(source: &LinuxWireguardInterfaceConfig, routing: &RoutingScope) -> bool {
    source.role == LinuxWireguardRole::Server
        || routing
            .protected_routes
            .iter()
            .any(|r| r.device_name != source.device_name)
}
fn protocol(source: &LinuxWireguardInterfaceConfig) -> io::Result<Protocol> {
    let protocol = if source.amnezia.is_some() {
        Protocol::Amneziawg
    } else {
        Protocol::Wireguard
    };
    #[cfg(not(feature = "amneziawg"))]
    if protocol == Protocol::Amneziawg {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native Linux AmneziaWG profile support is not built",
        ));
    }
    Ok(protocol)
}

fn prepare_peers(source: &mut LinuxWireguardInterfaceConfig) -> io::Result<Vec<Peer>> {
    let peers = compile_peers(source)?;
    let allowed: Vec<_> = peers
        .iter()
        .flat_map(|p| p.allowed_ips.iter().copied())
        .collect();
    normalize_scope(source, &allowed)?;
    validate_plain_profile(source)?;
    Ok(peers)
}
fn compile_peers(source: &LinuxWireguardInterfaceConfig) -> io::Result<Vec<Peer>> {
    if source.peers.is_empty() || source.peers.len() > 64 {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty peer set",
        ));
    }
    let mut peers = source
        .peers
        .iter()
        .map(|peer| compile_peer(source, peer))
        .collect::<io::Result<Vec<_>>>()?;
    peers.sort_by_key(|p| p.public_key.0);
    validate_peers(&peers, &source.private_key)?;
    Ok(peers)
}

fn compile_peer(
    source: &LinuxWireguardInterfaceConfig,
    peer: &crate::config::wireguard::WireguardPeer,
) -> io::Result<Peer> {
    let endpoint = peer_endpoint(source, peer)?;
    let allowed_ips = peer_prefixes(peer)?;
    if source.role == LinuxWireguardRole::Server && allowed_ips.iter().any(|p| p.prefix() == 0) {
        return Err(invalid(
            "native server site ownership cannot be a default prefix",
        ));
    }
    let keepalive = keepalive(source, peer)?;
    Ok(Peer {
        public_key: peer.public_key.clone(),
        preshared_key: peer.pre_shared_key.clone().filter(|k| k.0 != [0; 32]),
        endpoint,
        keepalive,
        allowed_ips,
    })
}

fn peer_endpoint(
    source: &LinuxWireguardInterfaceConfig,
    peer: &WireguardPeer,
) -> io::Result<Option<SocketAddr>> {
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|_| invalid("invalid literal Linux WireGuard endpoint"))
        })
        .transpose()?;
    if endpoint.is_none() && source.role != LinuxWireguardRole::Server {
        return Err(invalid("native client requires an endpoint"));
    }
    if endpoint.is_some_and(|e| !valid_endpoint(e, &source.underlay_routes)) {
        return Err(invalid(
            "Linux WireGuard endpoint exceeds its underlay policy",
        ));
    }
    Ok(endpoint)
}
fn keepalive(_source: &LinuxWireguardInterfaceConfig, peer: &WireguardPeer) -> io::Result<u32> {
    let keepalive = u32::from(peer.persistent_keepalive);
    #[cfg(feature = "amneziawg")]
    let keepalive = _source
        .amnezia
        .as_ref()
        .map(|p| {
            p.native_awg_profile(_source.mtu, peer.persistent_keepalive)
                .map(|p| p.keepalive)
        })
        .transpose()?
        .unwrap_or(keepalive);
    Ok(keepalive)
}

#[cfg(feature = "amneziawg")]
fn compile_amnezia(source: &LinuxWireguardInterfaceConfig) -> io::Result<Option<AmneziaProfile>> {
    source
        .amnezia
        .as_ref()
        .map(|profile| {
            Ok(AmneziaProfile {
                settings: profile.native_awg_profile(source.mtu, 0)?,
                protection: profile
                    .native_header_protection()
                    .copied()
                    .map(zeroize::Zeroizing::new),
            })
        })
        .transpose()
}

fn validate_owner(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
    if !matches!(
        source.backend,
        WireguardBackendPolicy::RequireNative | WireguardBackendPolicy::PreferNative
    ) {
        return Err(invalid(
            "Linux WireGuard requires an explicit native backend policy",
        ));
    }
    validate_names(source)?;
    validate_socket(source)
}
fn validate_names(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
    if !valid_link_name(&source.device_name)
        || !valid_link_name(&source.underlay_device)
        || source.device_name == source.underlay_device
    {
        return Err(invalid(
            "Linux WireGuard requires distinct device and underlay interface names",
        ));
    }
    if source.device_alias.is_empty()
        || source.device_alias.len() >= 256
        || !source
            .device_alias
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Err(invalid(
            "Linux WireGuard requires a valid operator interface alias",
        ));
    }
    Ok(())
}
fn validate_socket(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
    if source.listen_port == 0 || source.private_key.0 == [0; 32] {
        return Err(invalid(
            "Linux WireGuard requires a fixed listen port and a nonzero private key",
        ));
    }
    if source.underlay_mark == 0
        || source.underlay_mark & crate::config::tun::LinuxTunOptions::default().mark_mask != 0
        || matches!(source.underlay_table, 0 | 253..=255)
    {
        return Err(invalid(
            "Linux WireGuard requires a separate underlay mark and table",
        ));
    }
    Ok(())
}

fn peer_prefixes(peer: &crate::config::wireguard::WireguardPeer) -> io::Result<Vec<IpNetwork>> {
    if peer.allowed_ips.is_empty() || peer.allowed_ips.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty peer prefix list",
        ));
    }
    let mut prefixes = peer
        .allowed_ips
        .iter()
        .map(|value| {
            value
                .parse::<IpNetwork>()
                .map_err(|_| invalid("invalid Linux WireGuard peer prefix"))
                .and_then(canonical_network)
        })
        .collect::<io::Result<Vec<_>>>()?;
    prefixes.sort();
    prefixes.dedup();
    Ok(prefixes)
}

fn normalize_scope(
    source: &mut LinuxWireguardInterfaceConfig,
    allowed: &[IpNetwork],
) -> io::Result<()> {
    if source.routes.is_empty() || source.routes.len() > MAX_PREFIXES {
        return Err(invalid(
            "Linux WireGuard requires a bounded nonempty route list",
        ));
    }
    normalize_underlay(source)?;
    normalize_routes(source, allowed)?;
    if source
        .addresses
        .iter()
        .any(|address| address.ip().is_loopback() || !is_unicast_ip(address.ip()))
    {
        return Err(invalid(
            "Linux WireGuard interface addresses overlap the underlay",
        ));
    }
    source.addresses.sort();
    source.routes.sort();
    source.routes.dedup();
    Ok(())
}

fn normalize_underlay(source: &mut LinuxWireguardInterfaceConfig) -> io::Result<()> {
    if source.underlay_routes.is_empty() || source.underlay_routes.len() > MAX_PREFIXES {
        return Err(invalid("native WireGuard requires bounded underlay routes"));
    }
    for route in &mut source.underlay_routes {
        route.prefix = canonical_network(route.prefix)?;
        validate_gateway(route.prefix, route.gateway)?;
    }
    source.underlay_routes.sort_by_key(|r| r.prefix);
    if source
        .underlay_routes
        .windows(2)
        .any(|r| r[0].prefix == r[1].prefix)
    {
        return Err(invalid("duplicate native underlay route"));
    }
    Ok(())
}
fn normalize_routes(
    source: &mut LinuxWireguardInterfaceConfig,
    allowed: &[IpNetwork],
) -> io::Result<()> {
    for route in &mut source.routes {
        *route = canonical_network(*route)?;
        if !allowed.iter().any(|prefix| contains(*prefix, *route)) {
            return Err(invalid(
                "Linux WireGuard route exceeds the peer scope or captures the underlay",
            ));
        }
    }
    Ok(())
}

fn validate_peers(peers: &[Peer], key: &WireguardKey) -> io::Result<()> {
    let public = PublicKey::from(&StaticSecret::from(key.0)).to_bytes();
    let mut seen = Vec::new();
    let mut keys = BTreeSet::new();
    if peers.iter().map(|p| p.allowed_ips.len()).sum::<usize>() > 512 {
        return Err(invalid("native interface total prefix bound exceeded"));
    }
    for peer in peers {
        if peer.public_key.0 == [0; 32]
            || peer.public_key.0 == public
            || !keys.insert(peer.public_key.0)
        {
            return Err(invalid("invalid or duplicate native peer key"));
        }
        check_overlap(&mut seen, &peer.allowed_ips)?;
    }
    Ok(())
}

fn check_overlap(seen: &mut Vec<IpNetwork>, prefixes: &[IpNetwork]) -> io::Result<()> {
    for prefix in prefixes {
        if seen.iter().any(|p| overlaps(*p, *prefix)) {
            return Err(invalid("native device peer source prefixes overlap"));
        }
        seen.push(*prefix);
    }
    Ok(())
}
fn validate_plain_profile(source: &LinuxWireguardInterfaceConfig) -> io::Result<()> {
    let device = WireguardDeviceConfig {
        id: String::new(),
        traffic: Default::default(),
        backend: source.backend,
        private_key: source.private_key.clone(),
        addresses: source.addresses.iter().map(ToString::to_string).collect(),
        peers: source.peers.clone(),
        listen: None,
        bind_interface: None,
        peer_client_chain: None,
        mtu: source.mtu,
        inbound: None,
        resource_limits: Default::default(),
        amnezia: None,
    };
    device.validate_plain_native_settings()
}
