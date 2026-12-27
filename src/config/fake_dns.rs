use std::io;
use std::net::IpAddr;

use ipnetwork::IpNetwork;

use super::{
    ResolvedConfig, ResolvedRuleActionConfig, ResolvedRuleConfig, ResolvedServerProxyConfig,
    ResolvedShadowTlsServerHandshakeConfig, ValidatedConfigs,
};
use crate::address::NetLocation;
use crate::option_util::NoneOrSome;

pub(crate) fn protects_tun_endpoints(configs: &[ResolvedConfig]) -> bool {
    configs.iter().any(|config| {
        matches!(config, ResolvedConfig::TunServer(tun) if tun.auto_route || tun.dns_hijack == Some(true))
    })
}

#[cfg(unix)]
pub(crate) fn source_tun_endpoint_ips(
    configs: &[super::Config],
) -> impl Iterator<Item = IpAddr> + '_ {
    configs
        .iter()
        .filter_map(|config| match config {
            super::Config::TunServer(tun) => Some(tun),
            _ => None,
        })
        .flat_map(tun_ips)
}

fn tun_ips<R, D>(tun: &super::types::tun::TunRecord<R, D>) -> impl Iterator<Item = IpAddr> + '_ {
    [tun.address, tun.destination]
        .into_iter()
        .flatten()
        .chain(tun.addresses.iter().map(IpNetwork::ip))
        .chain(tun.virtual_dns_addresses())
}

pub(crate) fn tun_endpoint_ips(configs: &[ResolvedConfig]) -> impl Iterator<Item = IpAddr> + '_ {
    configs
        .iter()
        .filter_map(|config| match config {
            ResolvedConfig::TunServer(tun) => Some(&tun.settings),
            _ => None,
        })
        .flat_map(tun_ips)
}

fn reserved_gateway(base: IpAddr, ip: IpAddr) -> bool {
    match (base, ip) {
        (IpAddr::V4(base), IpAddr::V4(ip)) => u32::from(base).checked_add(1) == Some(u32::from(ip)),
        (IpAddr::V6(base), IpAddr::V6(ip)) => {
            u128::from(base).checked_add(1) == Some(u128::from(ip))
        }
        _ => false,
    }
}

pub(crate) fn validate_tun_endpoints(
    endpoints: impl IntoIterator<Item = IpAddr>,
    pool_ranges: &[IpNetwork],
) -> io::Result<()> {
    for ip in endpoints {
        let ip = ip.to_canonical();
        for range in pool_ranges.iter().filter(|range| range.contains(ip)) {
            // base+1 must be reserved in every overlapping pool, not just one.
            if !reserved_gateway(range.network(), ip) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "TUN interface/gateway overlaps an active or retained fake IP pool: {ip}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_tun_routing(ranges: &[IpNetwork], tun: &super::ResolvedTunConfig) -> io::Result<()> {
    rules(ranges, &tun.rules)?;
    rules(ranges, &tun.packet_rules)?;
    if tun.raw_destinations.iter().any(|prefix| {
        ranges
            .iter()
            .any(|fake| fake.contains(prefix.network()) || prefix.contains(fake.network()))
    }) {
        return Err(io::Error::other(
            "hybrid raw destinations overlap a synthetic DNS pool",
        ));
    }
    for endpoint in &tun.bootstrap_dns {
        reject(ranges, endpoint.ip(), "managed bootstrap endpoint")?;
    }
    Ok(())
}

fn reject(ranges: &[IpNetwork], ip: IpAddr, label: &str) -> io::Result<()> {
    if ranges
        .iter()
        .any(|range| range.contains(ip) || range.contains(ip.to_canonical()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} overlaps an active fake IP range or TUN endpoint: {ip}"),
        ));
    }
    Ok(())
}

fn target(ranges: &[IpNetwork], location: &NetLocation, label: &str) -> io::Result<()> {
    if let Some(address) = location.to_socket_addr_nonblocking() {
        reject(ranges, address.ip(), label)?;
    }
    Ok(())
}

fn rules(ranges: &[IpNetwork], rules: &NoneOrSome<ResolvedRuleConfig>) -> io::Result<()> {
    for rule in rules.iter() {
        if let ResolvedRuleActionConfig::Allow {
            override_address: Some(address),
            ..
        } = &rule.action
        {
            target(ranges, address, "rule override")?;
        }
    }
    Ok(())
}

fn protocol(ranges: &[IpNetwork], config: &ResolvedServerProxyConfig) -> io::Result<()> {
    match config {
        ResolvedServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => validate_tls(
            ranges,
            tls_targets,
            default_tls_target.as_deref(),
            shadowtls_targets,
            reality_targets,
        ),
        _ => validate_transport(ranges, config),
    }
}

fn validate_websockets<'a>(
    ranges: &[IpNetwork],
    targets: impl Iterator<Item = &'a super::resolved::ResolvedWebsocketServerConfig>,
) -> io::Result<()> {
    for target in targets {
        rules(ranges, &target.override_rules)?;
        protocol(ranges, &target.protocol)?;
    }
    Ok(())
}

fn validate_transport(ranges: &[IpNetwork], config: &ResolvedServerProxyConfig) -> io::Result<()> {
    match config {
        ResolvedServerProxyConfig::Websocket { targets } => {
            validate_websockets(ranges, targets.iter())?
        }
        ResolvedServerProxyConfig::SudokuMask(config) => protocol(ranges, &config.protocol)?,
        ResolvedServerProxyConfig::Xhttp(config) => protocol(ranges, &config.protocol)?,
        ResolvedServerProxyConfig::Vless { fallback, .. }
        | ResolvedServerProxyConfig::Anytls { fallback, .. } => {
            if let Some(address) = fallback {
                target(ranges, address, "authentication fallback destination")?;
            }
        }
        ResolvedServerProxyConfig::PortForward { targets } => {
            for address in targets.iter() {
                target(ranges, address, "port-forward destination")?;
            }
        }
        _ => {}
    }
    Ok(())
}

type Targets<T> = std::collections::HashMap<String, T>;

fn validate_tls(
    ranges: &[IpNetwork],
    tls_targets: &Targets<super::resolved::ResolvedTlsServerConfig>,
    default: Option<&super::resolved::ResolvedTlsServerConfig>,
    shadowtls_targets: &Targets<super::resolved::ResolvedShadowTlsServerConfig>,
    reality_targets: &Targets<super::resolved::ResolvedRealityServerConfig>,
) -> io::Result<()> {
    for server in tls_targets.values().chain(default) {
        rules(ranges, &server.override_rules)?;
        protocol(ranges, &server.protocol)?;
    }
    for server in shadowtls_targets.values() {
        validate_shadow(ranges, server)?;
    }
    for server in reality_targets.values() {
        target(ranges, &server.dest, "Reality fallback destination")?;
        rules(ranges, &server.override_rules)?;
        protocol(ranges, &server.protocol)?;
    }
    Ok(())
}

fn validate_shadow(
    ranges: &[IpNetwork],
    server: &super::resolved::ResolvedShadowTlsServerConfig,
) -> io::Result<()> {
    if let ResolvedShadowTlsServerHandshakeConfig::Remote(handshake) = &server.handshake {
        target(
            ranges,
            &handshake.address,
            "ShadowTLS handshake destination",
        )?;
    }
    rules(ranges, &server.override_rules)?;
    protocol(ranges, &server.protocol)
}

fn pool_ranges(config: &ValidatedConfigs) -> io::Result<Vec<IpNetwork>> {
    let pool_ranges: Result<Vec<IpNetwork>, _> = config
        .dns_groups
        .iter()
        .filter_map(|group| group.fake_ip.as_ref())
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse())
        .collect();
    pool_ranges.map_err(io::Error::other)
}

pub(super) fn validate(
    config: &mut ValidatedConfigs,
    selection: Option<&crate::control::selection::SelectionView>,
) -> io::Result<()> {
    let pool_ranges = pool_ranges(config)?;
    config.protect_packet_tunnels_from_synthetic(&pool_ranges)?;
    let endpoints: Vec<_> = tun_endpoint_ips(&config.configs)
        .map(|ip| IpNetwork::from(ip.to_canonical()))
        .collect();
    config.check_local_endpoints(&pool_ranges, &endpoints)?;
    if pool_ranges.is_empty() {
        return Ok(());
    }
    validate_tun_endpoints(tun_endpoint_ips(&config.configs), &pool_ranges)?;
    let mut forbidden = pool_ranges;
    forbidden.extend(endpoints);
    config.validate_network_endpoints_with_selection(&forbidden, selection)
}

impl ValidatedConfigs {
    fn check_local_endpoints(
        &self,
        pools: &[IpNetwork],
        endpoints: &[IpNetwork],
    ) -> io::Result<()> {
        let protect = protects_tun_endpoints(&self.configs);
        if let Some(ntp) = &self.ntp {
            target(pools, &ntp.server, "NTP server")?;
            if protect {
                target(endpoints, &ntp.server, "NTP server")?;
            }
        }
        if pools.is_empty() && protect {
            for group in &self.dns_groups {
                for ip in group.hosts.addresses() {
                    reject(endpoints, ip, "static hosts address")?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn protect_packet_tunnels_from_synthetic(
        &mut self,
        _pools: &[IpNetwork],
    ) -> io::Result<()> {
        if let Some(plan) = &mut self.packet_plan {
            plan.exclude_synthetic(_pools)?;
        }
        #[cfg(any(target_os = "linux", windows))]
        self.protect_native_interfaces(_pools)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn protect_native_interfaces(&self, pools: &[IpNetwork]) -> io::Result<()> {
        let Some(native) = &self.linux_wireguard else {
            return Ok(());
        };
        for interface in &native.interfaces {
            let scope = &interface.scope;
            let peers = interface.peers.iter().flat_map(|peer| &peer.allowed_ips);
            let underlay = scope.underlay_routes.iter().map(|route| &route.prefix);
            let prefixes = scope
                .addresses
                .iter()
                .chain(&scope.routes)
                .chain(peers)
                .chain(underlay);
            protect_native_scope(pools, prefixes)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn protect_native_interfaces(&self, pools: &[IpNetwork]) -> io::Result<()> {
        let Some(native) = &self.windows_wireguard else {
            return Ok(());
        };
        for interface in &native.interfaces {
            let peers = interface.peers.iter().flat_map(|peer| &peer.allowed_ips);
            let prefixes = interface
                .addresses
                .iter()
                .chain(&interface.routes)
                .chain(peers)
                .chain(std::iter::once(&interface.underlay_prefix));
            protect_native_scope(pools, prefixes)?;
        }
        let forwarding = native
            .forwarding
            .iter()
            .flat_map(|rule| [&rule.source, &rule.destination]);
        protect_native_scope(pools, forwarding)
    }

    pub(crate) fn validate_network_endpoints(&mut self, ranges: &[IpNetwork]) -> io::Result<()> {
        let selection = self
            .catalog
            .as_ref()
            .map(|catalog| catalog.selection.clone());
        self.validate_network_endpoints_with_selection(ranges, selection.as_deref())
    }

    fn validate_network_endpoints_with_selection(
        &mut self,
        ranges: &[IpNetwork],
        selection: Option<&crate::control::selection::SelectionView>,
    ) -> io::Result<()> {
        if let Some(ntp) = &self.ntp {
            target(ranges, &ntp.server, "NTP server")?;
        }
        self.validate_rule_source_endpoints(ranges)?;
        if let Some(selection) = selection {
            validate_probe_endpoints(ranges, selection)?;
        }
        self.validate_listeners(ranges)?;
        self.validate_dns_endpoints(ranges)?;
        self.validate_wireguard_endpoints(ranges)?;
        self.visit_clients(&mut |client| {
            target(ranges, &client.address, "proxy endpoint")?;
            if let Some(download) = crate::xhttp::connector::download_endpoint(&client.protocol) {
                target(ranges, download, "XHTTP download endpoint")?;
            }
            Ok(())
        })
    }

    fn validate_listeners(&self, ranges: &[IpNetwork]) -> io::Result<()> {
        for config in &self.configs {
            match config {
                ResolvedConfig::Server(server) => {
                    rules(ranges, &server.rules)?;
                    protocol(ranges, &server.protocol)?;
                }
                ResolvedConfig::TunServer(tun) => validate_tun_routing(ranges, tun)?,
            }
        }
        Ok(())
    }

    fn validate_rule_source_endpoints(&self, ranges: &[IpNetwork]) -> io::Result<()> {
        for source in &self.remote_rules {
            let bootstrap = source
                .download
                .as_ref()
                .map(|download| &download.bootstrap_url)
                .filter(|name| {
                    !self
                        .dns_groups
                        .iter()
                        .any(|group| group.name == name.as_str())
                });
            for value in source.url.iter().chain(bootstrap) {
                reject_literal_url(ranges, value, "rule download/bootstrap endpoint")?;
            }
        }
        Ok(())
    }

    fn validate_dns_endpoints(&self, ranges: &[IpNetwork]) -> io::Result<()> {
        for group in &self.dns_groups {
            for ip in group.hosts.addresses() {
                reject(ranges, ip, "static hosts address")?;
            }
            for spec in &group.specs {
                for value in std::iter::once(spec.url.as_str()).chain(spec.bootstrap_url.as_deref())
                {
                    reject_literal_url(ranges, value, "DNS/bootstrap endpoint")?;
                }
            }
        }
        Ok(())
    }

    fn validate_wireguard_endpoints(&self, ranges: &[IpNetwork]) -> io::Result<()> {
        for endpoint in &self.wireguard_endpoints {
            if let Some(inbound) = &endpoint.inbound {
                rules(ranges, &inbound.rules)?;
            }
            for peer in &endpoint.peers {
                if let Some(address) = &peer.endpoint {
                    let address = NetLocation::from_str(address, None)?;
                    target(ranges, &address, "WireGuard endpoint")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", windows))]
fn protect_native_scope<'a>(
    pools: &[IpNetwork],
    scope: impl Iterator<Item = &'a IpNetwork>,
) -> io::Result<()> {
    if scope.into_iter().any(|prefix| {
        pools
            .iter()
            .any(|pool| prefix.contains(pool.network()) || pool.contains(prefix.network()))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native WireGuard scope overlaps an active or retained fake IP pool",
        ));
    }
    Ok(())
}

fn validate_probe_endpoints(
    ranges: &[IpNetwork],
    selection: &crate::control::selection::SelectionView,
) -> io::Result<()> {
    let urls = selection
        .automatic
        .0
        .values()
        .map(|group| group.config.url.as_str());
    for url in urls {
        let url = url::Url::parse(url).map_err(io::Error::other)?;
        let ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            _ => None,
        };
        if let Some(ip) = ip {
            reject(ranges, ip, "url-test URL")?;
        }
    }
    Ok(())
}

fn reject_literal_url(ranges: &[IpNetwork], value: &str, label: &str) -> io::Result<()> {
    let Ok(url) = url::Url::parse(value) else {
        return Ok(());
    };
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        Some(url::Host::Domain(host)) => host.parse::<IpAddr>().ok(),
        _ => None,
    };
    ip.map_or(Ok(()), |ip| reject(ranges, ip, label))
}

#[cfg(test)]
mod tests;
