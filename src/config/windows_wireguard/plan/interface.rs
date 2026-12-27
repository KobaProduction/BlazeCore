use super::*;
const MAX_NETWORKS: usize = 256;

pub(super) fn compile_interfaces(
    mut configs: Vec<WindowsWireguardInterfaceConfig>,
    limits: GlobalLimits,
) -> io::Result<Vec<WindowsWireguardInterfacePlan>> {
    if configs.is_empty() || configs.len() > 16 {
        return Err(invalid(
            "WireGuardNT requires a bounded nonempty interface collection",
        ));
    }
    configs.sort_by(|a, b| a.adapter_guid.cmp(&b.adapter_guid));
    let mut interfaces: Vec<WindowsWireguardInterfacePlan> = Vec::new();
    for interface in configs {
        let plan = compile_interface(interface, limits)?;
        check_unique(&interfaces, &plan)?;
        interfaces.push(plan);
    }
    interfaces.sort_by_key(|i| i.adapter_guid);
    Ok(interfaces)
}

fn check_unique(
    interfaces: &[WindowsWireguardInterfacePlan],
    plan: &WindowsWireguardInterfacePlan,
) -> io::Result<()> {
    if interfaces.iter().any(|i| {
        i.adapter_guid == plan.adapter_guid
            || i.adapter_name == plan.adapter_name
            || i.listen_port == plan.listen_port
            || i.public_key == plan.public_key
    }) {
        return Err(invalid(
            "duplicate WireGuardNT adapter, key or listen socket",
        ));
    }
    if interfaces
        .iter()
        .any(|i| i.routes.iter().any(|r| plan.routes.contains(r)))
    {
        return Err(invalid("ambiguous WireGuardNT protected route ownership"));
    }
    Ok(())
}

fn compile_interface(
    mut config: WindowsWireguardInterfaceConfig,
    limits: GlobalLimits,
) -> io::Result<WindowsWireguardInterfacePlan> {
    check_preset(&config, limits)?;
    let adapter_guid = guid(&config.adapter_guid)?;
    let underlay_guid = guid(&config.underlay_guid)?;
    if adapter_guid == underlay_guid {
        return Err(invalid(
            "Windows WireGuardNT requires a distinct underlay interface",
        ));
    }
    validate_scope(&mut config)?;
    build_plan(config, adapter_guid, underlay_guid)
}
fn compile_peers(
    config: &WindowsWireguardInterfaceConfig,
) -> io::Result<Vec<WindowsWireguardPeerPlan>> {
    config
        .peers
        .iter()
        .map(|peer| {
            Ok(WindowsWireguardPeerPlan {
                public_key: peer.public_key.0,
                endpoint: literal_endpoint(peer.endpoint.as_deref())?,
                allowed_ips: peer.allowed_ips.clone(),
                keepalive: peer.persistent_keepalive,
            })
        })
        .collect()
}
fn build_plan(
    config: WindowsWireguardInterfaceConfig,
    adapter_guid: Uuid,
    underlay_guid: Uuid,
) -> io::Result<WindowsWireguardInterfacePlan> {
    let peers = compile_peers(&config)?;
    Ok(WindowsWireguardInterfacePlan {
        role: config.role,
        backend: config.backend,
        adapter_name: config.adapter_name,
        adapter_guid,
        underlay_guid,
        underlay_prefix: config.underlay_prefix,
        mtu: config.mtu,
        addresses: config.addresses,
        routes: config.routes,
        listen_port: config.listen_port,
        public_key: config.public_key.0,
        peers,
    })
}

fn check_preset(config: &WindowsWireguardInterfaceConfig, limits: GlobalLimits) -> io::Result<()> {
    if !matches!(
        config.backend,
        WireguardBackendPolicy::RequireNative | WireguardBackendPolicy::PreferNative
    ) {
        return Err(invalid(
            "Windows WireGuardNT requires an explicit native backend policy",
        ));
    }
    validate_adapter(config)?;
    check_limits(limits)
}

fn validate_adapter(config: &WindowsWireguardInterfaceConfig) -> io::Result<()> {
    if config.adapter_name.trim().is_empty()
        || config.adapter_name.encode_utf16().count() >= 128
        || config.adapter_name.chars().any(char::is_control)
        || config.listen_port == 0
        || !(1280..=1420).contains(&config.mtu)
        || config.public_key.0 == [0; 32]
        || !valid_peer_keys(config)
    {
        return Err(invalid("invalid Windows WireGuardNT adapter settings"));
    }
    Ok(())
}
fn valid_peer_keys(config: &WindowsWireguardInterfaceConfig) -> bool {
    !config.peers.is_empty()
        && config.peers.len() <= 64
        && config
            .peers
            .iter()
            .all(|p| p.public_key.0 != [0; 32] && p.public_key.0 != config.public_key.0)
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
            "Windows WireGuardNT does not support global flow admission limits",
        ));
    }
    Ok(())
}

fn valid_endpoint(endpoint: &SocketAddr) -> bool {
    endpoint.port() != 0
        && endpoint.ip().to_canonical() == endpoint.ip()
        && !endpoint.ip().is_loopback()
        && is_unicast_ip(endpoint.ip())
        && !matches!(endpoint,SocketAddr::V6(v6) if v6.scope_id()!=0 || v6.flowinfo()!=0)
}
fn literal_endpoint(endpoint: Option<&str>) -> io::Result<SocketAddr> {
    endpoint.and_then(|s|s.parse::<SocketAddr>().ok()).filter(valid_endpoint)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported,"WireGuardNT requires fixed literal endpoints with verified underlay host routes; learned endpoint binding is unavailable"))
}

fn validate_scope(config: &mut WindowsWireguardInterfaceConfig) -> io::Result<()> {
    validate_addresses(config)?;
    if !canonical(config.underlay_prefix) {
        return Err(invalid("invalid Windows WireGuardNT underlay prefix"));
    }
    let prefixes = peer_prefixes(config)?;
    canonicalize(&mut config.routes)?;
    if config.routes.iter().any(|route| {
        !prefixes.iter().any(|p| contains(*p, *route))
            || !config
                .addresses
                .iter()
                .any(|a| a.is_ipv4() == route.is_ipv4())
    }) {
        return Err(invalid("WireGuardNT routes exceed peer scope"));
    }
    config.addresses.sort_unstable();
    Ok(())
}

fn validate_addresses(config: &WindowsWireguardInterfaceConfig) -> io::Result<()> {
    if config.addresses.is_empty()
        || config.addresses.len() > 2
        || config.addresses.iter().any(|address| {
            address.ip().to_canonical() != address.ip()
                || address.ip().is_loopback()
                || !is_unicast_ip(address.ip())
                || overlaps(*address, config.underlay_prefix)
        })
        || config
            .addresses
            .windows(2)
            .any(|pair| pair[0].is_ipv4() == pair[1].is_ipv4())
    {
        return Err(invalid(
            "Windows WireGuardNT requires one local address per active IP family",
        ));
    }
    Ok(())
}

fn peer_prefixes(config: &mut WindowsWireguardInterfaceConfig) -> io::Result<Vec<IpNetwork>> {
    let mut keys = std::collections::BTreeSet::new();
    let mut prefixes = Vec::new();
    for peer in &mut config.peers {
        canonicalize(&mut peer.allowed_ips)?;
        if !keys.insert(peer.public_key.0) || peer.allowed_ips.iter().any(|p| prefixes.contains(p))
        {
            return Err(invalid(
                "WireGuardNT peer source ownership overlaps or key is repeated",
            ));
        }
        prefixes.extend_from_slice(&peer.allowed_ips);
    }
    config.peers.sort_by_key(|p| p.public_key.0);
    Ok(prefixes)
}
fn canonicalize(networks: &mut [IpNetwork]) -> io::Result<()> {
    if networks.is_empty()
        || networks.len() > MAX_NETWORKS
        || networks.iter().any(|prefix| !canonical(*prefix))
    {
        return Err(invalid("invalid Windows WireGuardNT protected prefixes"));
    }
    networks.sort_unstable();
    if networks.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid("duplicate Windows WireGuardNT protected prefix"));
    }
    Ok(())
}

fn overlaps(a: IpNetwork, b: IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}
