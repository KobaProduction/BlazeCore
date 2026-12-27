use super::*;

pub(super) fn parse_alias(alias: &std::ffi::OsStr) -> io::Result<&str> {
    let alias = alias
        .to_str()
        .ok_or_else(|| invalid("invalid fixture alias"))?;
    if !alias.starts_with("BCNT-Test-")
        || !(11..=63).contains(&alias.len())
        || !alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(invalid(
            "use a fresh BCNT-Test- alias and an alphanumeric suffix",
        ));
    }
    Ok(alias)
}

pub(super) fn parse_config(
    key_file: &std::ffi::OsStr,
    listen_port: &std::ffi::OsStr,
    peers: &[OsString],
) -> io::Result<Configuration> {
    let key_file = Path::new(key_file);
    if !key_file.is_absolute() {
        return Err(invalid("fixture key file path must be absolute"));
    }
    let listen_port = parse(listen_port)?;
    if listen_port == 0 {
        return Err(invalid("fixture requires a fixed nonzero listen port"));
    }
    let peers = parse_peers(peers)?;
    let config = configuration(key_file, listen_port, &peers)?;
    Ok(config)
}

pub(super) fn parse_peers(args: &[OsString]) -> io::Result<Vec<Peer>> {
    validate_peer_args(args)?;
    let mut peers = Vec::new();
    let mut endpoints = std::collections::HashSet::new();
    let mut prefixes = std::collections::HashSet::new();
    for [endpoint, allowed] in args.as_chunks::<2>().0 {
        let peer = parse_peer(endpoint, allowed)?;
        if !endpoints.insert(peer.endpoint)
            || peer.prefixes.iter().any(|prefix| !prefixes.insert(*prefix))
            || prefixes.len() > MAX_PREFIXES
        {
            return Err(invalid(
                "fixture requires unique endpoints and at most 32 distinct AllowedIPs",
            ));
        }
        peers.push(peer);
    }
    Ok(peers)
}

pub(super) fn validate_peer_args(args: &[OsString]) -> io::Result<()> {
    if args.is_empty() || !args.len().is_multiple_of(2) || args.len() > MAX_PEERS * 2 {
        return Err(invalid(
            "expected one to sixteen endpoint and AllowedIPs pairs",
        ));
    }
    Ok(())
}

pub(super) fn parse_peer(
    endpoint: &std::ffi::OsStr,
    allowed: &std::ffi::OsStr,
) -> io::Result<Peer> {
    let endpoint = parse_endpoint(endpoint)?;
    let allowed = allowed
        .to_str()
        .ok_or_else(|| invalid("invalid fixture AllowedIPs"))?;
    let prefixes = allowed
        .split(',')
        .take(MAX_PREFIXES + 1)
        .map(parse_prefix)
        .collect::<io::Result<Vec<_>>>()?;
    if prefixes
        .iter()
        .any(|prefix| prefix.address == endpoint.ip())
    {
        return Err(invalid(
            "the protected address and transport endpoint must differ",
        ));
    }
    Ok(Peer { endpoint, prefixes })
}

pub(super) fn parse_endpoint(endpoint: &std::ffi::OsStr) -> io::Result<SocketAddr> {
    let endpoint: SocketAddr = parse(endpoint)?;
    if endpoint.port() == 0 || !fixture_address(endpoint.ip()) {
        return Err(invalid(
            "fixture requires a fixed unicast endpoint and UDP port",
        ));
    }
    Ok(endpoint)
}

pub(super) fn parse_prefix(value: &str) -> io::Result<Prefix> {
    let malformed = || invalid("expected an IP address or canonical AllowedIPs CIDR");
    let (address, cidr) = match value.split_once('/') {
        Some((address, cidr)) => (address, Some(cidr.parse().map_err(|_| malformed())?)),
        None => (value, None),
    };
    let address: IpAddr = address.parse().map_err(|_| malformed())?;
    let (width, zero_bits) = match address {
        IpAddr::V4(address) => (32, u32::from(address).trailing_zeros()),
        IpAddr::V6(address) => (128, u128::from(address).trailing_zeros()),
    };
    let cidr = cidr.unwrap_or(width);
    if cidr > width
        || zero_bits < u32::from(width - cidr)
        || !(cidr == 0 || fixture_address(address))
    {
        return Err(malformed());
    }
    Ok(Prefix { address, cidr })
}

pub(super) fn fixture_address(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !matches!(ip, IpAddr::V4(address) if address.is_broadcast())
}
