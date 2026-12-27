use super::*;
use crate::dns::IpStrategy;
impl DnsRegistry {
    #[cfg(all(test, unix))]
    pub(crate) fn for_rule_bootstrap(
        configs: &[crate::config::Config],
        retained_ranges: &[IpNetwork],
        limits: GlobalLimits,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::for_rule_bootstrap_with_workers(
            configs,
            retained_ranges,
            limits,
            &RuntimeDns::standalone(resources).factory(WorkerCount::STANDALONE),
        )
    }

    #[cfg(unix)]
    pub(crate) fn for_rule_bootstrap_with_workers(
        configs: &[crate::config::Config],
        retained_ranges: &[IpNetwork],
        limits: GlobalLimits,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        let mut forbidden = retained_ranges.to_vec();
        for config in configs {
            append_ranges(config, &mut forbidden)?;
        }
        let protect_tun_endpoints = configs.iter().any(|config| {
            matches!(config, crate::config::Config::TunServer(tun) if tun.auto_route || tun.dns_hijack == Some(true))
        });
        if !forbidden.is_empty() || protect_tun_endpoints {
            forbidden.extend(
                crate::config::source_tun_endpoint_ips(configs)
                    .map(|ip| IpNetwork::from(ip.to_canonical())),
            );
        }
        Ok(Self {
            limits,
            workers: factory.workers(),
            forbidden: forbidden.into(),
            ..Self::with_runtime(RuntimeDns::new(factory))
        })
    }

    #[cfg(any(unix, test))]
    pub(crate) async fn rule_bootstrap(&self, url: &str) -> std::io::Result<Arc<dyn Resolver>> {
        if let Some(resolver) = self.get_by_name(url) {
            if self.system_groups.get(url) == Some(&true) {
                SystemResolver::check_native_configuration(
                    self.forbidden.clone(),
                    &self.runtime.egress,
                )
                .await?;
            }
            return Ok(real_only(resolver, self.forbidden.clone()));
        }
        let server = literal(url)?;
        self.check_bootstrap(&server).await?;
        build_native_bootstrap(server, self.limits, &self.forbidden, &self.runtime)
    }
    #[cfg(any(unix, test))]
    async fn check_bootstrap(&self, server: &ParsedDnsServer) -> std::io::Result<()> {
        let ip = match server {
            ParsedDnsServer::System => return self.check_native().await,
            ParsedDnsServer::Udp { addr }
            | ParsedDnsServer::Tcp { addr }
            | ParsedDnsServer::Tls { addr, .. }
            | ParsedDnsServer::Https { addr, .. }
            | ParsedDnsServer::H3 { addr, .. } => addr.ip(),
        };
        if self
            .forbidden
            .iter()
            .any(|range| range.contains(ip) || range.contains(ip.to_canonical()))
        {
            return Err(crate::rules::invalid(
                "rule bootstrap endpoint overlaps a synthetic endpoint",
            ));
        }
        Ok(())
    }
    #[cfg(any(unix, test))]
    async fn check_native(&self) -> std::io::Result<()> {
        SystemResolver::check_native_configuration(self.forbidden.clone(), &self.runtime.egress)
            .await
    }
}
#[cfg(any(unix, test))]
fn literal(url: &str) -> std::io::Result<ParsedDnsServer> {
    let parsed = ParsedDnsUrl::parse(url)
        .map_err(|_| crate::rules::invalid("invalid rule bootstrap_url"))?;
    if parsed.has_hostname() {
        return Err(crate::rules::invalid(
            "rule bootstrap URL must use an IP address",
        ));
    }
    let server = parsed
        .to_parsed_server(None)
        .map_err(std::io::Error::other)?;
    Ok(server)
}
#[cfg(unix)]
fn append_ranges(
    config: &crate::config::Config,
    forbidden: &mut Vec<IpNetwork>,
) -> std::io::Result<()> {
    let policy = policy(config);
    if let Some(options) = policy.and_then(|policy| policy.options()) {
        options.validate()?;
        for range in options.ipv4_range.iter().chain(options.ipv6_range.iter()) {
            forbidden.push(range.parse::<IpNetwork>().map_err(std::io::Error::other)?);
        }
    }
    Ok(())
}
#[cfg(unix)]
fn policy(config: &crate::config::Config) -> Option<&crate::dns::fake_ip::FakeIpConfig> {
    match config {
        crate::config::Config::GlobalSettings(settings) => settings
            .default_dns
            .as_ref()
            .and_then(|dns| dns.fake_ip.as_ref()),
        crate::config::Config::DnsConfigGroup(group) => group.fake_ip.as_ref(),
        crate::config::Config::Server(server) => {
            server.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref())
        }
        crate::config::Config::TunServer(tun) => {
            tun.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref())
        }
        _ => None,
    }
}
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) async fn wireguard_endpoint_resolver(
    config: &crate::config::ValidatedConfigs,
    ranges: &[IpNetwork],
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let mut forbidden = ranges.to_vec();
    forbidden.extend(
        crate::config::tun_endpoint_ips(&config.configs)
            .map(|ip| IpNetwork::from(ip.to_canonical())),
    );
    let registry = DnsRegistry {
        limits: config.global_limits,
        workers: factory.workers(),
        forbidden: forbidden.into(),
        ..DnsRegistry::with_runtime(RuntimeDns::new(factory))
    };
    let native = real_only(registry.runtime.clone(), registry.forbidden.clone());
    let peer = peer_bootstrap(config, &registry, &native)?;
    let proxy = registry
        .carrier_bootstrap(&config.dns_groups)
        .await?
        .unwrap_or(native);
    Ok(registry.roles.bind(peer, proxy))
}

#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
fn peer_bootstrap(
    config: &crate::config::ValidatedConfigs,
    registry: &DnsRegistry,
    native: &Arc<dyn Resolver>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let Some(address) = config.wireguard_bootstrap_dns else {
        return Ok(native.clone());
    };
    let ip = validate_address(address, &registry.forbidden, config)?;
    let server = ParsedDnsServer::Udp {
        addr: std::net::SocketAddr::new(ip, address.port()),
    };
    wireguard(
        server,
        &registry.forbidden,
        registry.limits,
        registry.runtime.clone(),
    )
}
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
fn wireguard(
    server: ParsedDnsServer,
    ranges: &[IpNetwork],
    limits: GlobalLimits,
    runtime: Arc<RuntimeDns>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let at = runtime.resources.network_revision().checkpoint();
    let forbidden = ranges.to_vec().into();
    let resolver = build_native_bootstrap(server.clone(), limits, &forbidden, &runtime)?;
    Ok(Arc::new(WireguardBootstrap {
        server,
        limits,
        forbidden,
        runtime,
        resolved: parking_lot::Mutex::new((at, resolver)),
    }))
}
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
fn validate_address(
    address: std::net::SocketAddr,
    ranges: &[IpNetwork],
    config: &crate::config::ValidatedConfigs,
) -> std::io::Result<std::net::IpAddr> {
    let ip = address.ip().to_canonical();
    if address.port() == 0
        || !crate::address::is_unicast_ip(ip)
        || matches!(address, std::net::SocketAddr::V6(v6)
            if v6.scope_id() != 0 || v6.flowinfo() != 0 || v6.ip().is_unicast_link_local())
        || ranges.iter().any(|range| range.contains(ip))
        || crate::config::tun_endpoint_ips(&config.configs)
            .any(|endpoint| endpoint.to_canonical() == ip)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wireguard_bootstrap_dns requires a unicast DNS address outside synthetic addresses and TUN endpoints",
        ));
    }
    Ok(ip)
}
#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
type BootstrapResolution = (crate::resources::NetworkCheckpoint, Arc<dyn Resolver>);

#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
#[derive(Debug)]
struct WireguardBootstrap {
    server: ParsedDnsServer,
    limits: GlobalLimits,
    forbidden: Arc<[IpNetwork]>,
    runtime: Arc<RuntimeDns>,
    resolved: parking_lot::Mutex<BootstrapResolution>,
}

#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
impl Resolver for WireguardBootstrap {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        let mut resolved = self.resolved.lock();
        let at = self.runtime.resources.network_revision().checkpoint();
        if resolved.0 != at {
            match build_native_bootstrap(
                self.server.clone(),
                self.limits,
                &self.forbidden,
                &self.runtime,
            ) {
                Ok(resolver) => *resolved = (at, resolver),
                Err(error) => return Box::pin(std::future::ready(Err(error))),
            }
        }
        resolved.1.resolve_location(location)
    }
}

pub(super) fn build_native_bootstrap(
    server: ParsedDnsServer,
    limits: GlobalLimits,
    forbidden: &Arc<[IpNetwork]>,
    runtime: &Arc<RuntimeDns>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let native = real_only(runtime.clone(), forbidden.clone());
    let factory = runtime.factory(WorkerCount::STANDALONE);
    let entry = ParsedDnsServerEntry {
        server,
        client_chain: Arc::new(factory.build_direct_group(native.clone())),
        bootstrap_resolver: native,
        ip_strategy: IpStrategy::default(),
        timeout_secs: 10,
        connect_timeout_secs: 5,
        attempts: 2,
        native_cache_secs: 0,
    };
    Ok(real_only(
        entries::build_resolver_with_limits(vec![entry], limits, forbidden.clone(), runtime)?,
        forbidden.clone(),
    ))
}
