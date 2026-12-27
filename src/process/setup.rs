//! Prepare DNS, endpoints and control state before activation.
use super::*;
use crate::control::runtime::{ControlService, Generation};
type PendingGeneration = Option<(u64, Vec<serde_json::Value>)>;
type Components<'a, 'b> = preparation::Prepared<ProcessPreparation<'a, 'b>>;
pub(super) async fn resolve_listener_bindings(
    configs: &mut [ResolvedConfig],
    egress: &EgressSockets,
) -> io::Result<()> {
    for config in configs {
        let ResolvedConfig::Server(server) = config else {
            continue;
        };
        let BindLocation::Address(addresses) = &server.bind_location else {
            continue;
        };
        let addresses = addresses.clone();
        let egress = egress.clone();
        let resolved = tokio::task::spawn_blocking(move || resolve_addresses(addresses, &egress))
            .await
            .map_err(io::Error::other)??;
        server.bind_location = BindLocation::Address(OneOrSome::Some(resolved));
    }
    Ok(())
}
fn resolve_addresses(
    addresses: OneOrSome<crate::address::NetLocationPortRange>,
    egress: &EgressSockets,
) -> io::Result<Vec<crate::address::NetLocationPortRange>> {
    let mut resolved = Vec::new();
    for address in addresses.iter() {
        resolve_address(address, egress, &mut resolved)?;
    }
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "listener address resolved to no addresses",
        ));
    }
    Ok(resolved)
}
fn resolve_address(
    address: &crate::address::NetLocationPortRange,
    egress: &EgressSockets,
    resolved: &mut Vec<crate::address::NetLocationPortRange>,
) -> io::Result<()> {
    let socket_addrs = address.to_socket_addrs_for(egress)?;
    // NetLocation has no scope ID; retain scoped literals in their original form.
    if socket_addrs
        .iter()
        .any(|addr| matches!(addr, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0))
    {
        resolved.push(address.clone());
        return Ok(());
    }
    for socket_addr in socket_addrs {
        resolved.push(NetLocation::from_ip_addr(socket_addr.ip(), socket_addr.port()).into());
    }
    Ok(())
}
fn apply_managed_tun_defaults(configs: &mut [ResolvedConfig]) {
    for config in configs {
        if let ResolvedConfig::TunServer(tun) = config
            && tun.auto_route
            && tun.dns_hijack.is_none()
        {
            tun.dns_hijack = Some(true);
        }
    }
}

fn initialize_controller(
    control: &mut Option<crate::control::runtime::ControlService>,
    validated: &ValidatedConfigs,
    reloading: bool,
) -> io::Result<()> {
    if control.is_some() || validated.catalog.is_none() {
        return Ok(());
    }
    if reloading
        && (!validated.control.listeners.is_empty() || validated.control.cache_file_path.is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enabling controller or cache_file_path requires a restart",
        ));
    }
    *control = Some(crate::control::runtime::ControlService::new(
        validated.control.clone(),
    )?);
    Ok(())
}
struct ProcessPreparation<'a, 'transport> {
    factory: &'a ClientTransportFactory<'transport>,
    previous_dns: Option<&'a DnsRegistry>,
    previous_servers: Option<&'a PreparedServers>,
}

impl preparation::Resources for ProcessPreparation<'_, '_> {
    type Config = ValidatedConfigs;
    #[cfg(any(unix, windows))]
    type WireGuard = crate::wireguard::Prepared;
    #[cfg(not(any(unix, windows)))]
    type WireGuard = ();
    type Certificates = crate::certificates::Registry;
    type Dns = DnsRegistry;
    type Error = io::Error;

    async fn prepare_wireguard(
        &mut self,
        config: &mut Self::Config,
    ) -> io::Result<Self::WireGuard> {
        #[cfg(any(unix, windows))]
        {
            crate::wireguard::Prepared::for_reload(
                config,
                self.previous_dns.map_or(&[], DnsRegistry::forbidden_ranges),
                self.factory,
                self.previous_servers.map(|previous| &previous.wireguard),
            )
            .await
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = config;
            Ok(())
        }
    }

    async fn prepare_certificates(
        &mut self,
        config: &mut Self::Config,
    ) -> io::Result<Self::Certificates> {
        let previous = self.previous_servers.map(|servers| &servers.certificates);
        let retiring = self
            .previous_servers
            .map_or(&[][..], |servers| servers.validated.configs.as_slice());
        crate::certificates::Registry::prepare_with_retiring_at(
            config,
            previous,
            retiring,
            self.factory,
        )
        .await
    }
}

impl preparation::ProcessCandidate for ProcessPreparation<'_, '_> {
    type TunEndpoints = Vec<std::net::IpAddr>;

    async fn resolve_listener_bindings(&mut self, config: &mut Self::Config) -> io::Result<()> {
        resolve_listener_bindings(&mut config.configs, self.factory.egress()).await
    }

    fn collect_tun_endpoints(&mut self, config: &Self::Config) -> Self::TunEndpoints {
        crate::config::tun_endpoint_ips(&config.configs).collect()
    }

    fn refresh_catalog(&mut self, config: &mut Self::Config) -> io::Result<()> {
        config.refresh_catalog()
    }

    async fn check_interception(&mut self, config: &Self::Config) -> io::Result<()> {
        dns::check_interception(&config.configs, &config.dns_groups, self.factory.egress()).await
    }

    async fn prepare_candidate_dns(
        &mut self,
        config: &mut Self::Config,
        endpoints: Self::TunEndpoints,
    ) -> io::Result<Self::Dns> {
        let protect_endpoints = config::protects_tun_endpoints(&config.configs);
        DnsRegistry::prepare_validated(
            config,
            self.previous_dns,
            dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            self.factory,
        )
        .await
    }

    fn dns_memory_limits(&mut self, config: &Self::Config) -> preparation::DnsMemoryLimits {
        preparation::DnsMemoryLimits {
            live: self.factory.resources().limits().quic_memory_bytes,
            candidate: config.global_limits.quic_memory_bytes,
        }
    }

    fn with_dns_limit_advisory(
        &mut self,
        error: Self::Error,
        limits: preparation::DnsMemoryLimits,
    ) -> Self::Error {
        let preparation::DnsMemoryLimits { live, candidate } = limits;
        io::Error::new(
            error.kind(),
            format!(
                "{error}; DNS preparation uses the live QUIC cap {live:?}, not the candidate cap {candidate:?}"
            ),
        )
    }
}
#[cfg(test)]
pub(super) async fn prepare_with_scope(
    paths: &[String],
    previous: Option<&PreparedServers>,
    resources: &Arc<resources::ResourceScope>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> io::Result<PreparedServers> {
    let services = PreparationServices {
        previous_servers: None,
        browser: previous.map_or(&Dialer::Native, |previous| &previous.browser),
        egress: previous.map_or(&EgressSockets::Standalone, |previous| &previous.egress),
        security,
        network: &crate::desktop::NetworkSession::default(),
        resources,
        workers: previous.map_or(WorkerCount::STANDALONE, |previous| previous.workers),
    };
    let candidate = config::load_config_candidate(paths, true).await?;
    let dns = previous.map(|previous| &previous.dns);
    prepare_tracking(
        paths,
        candidate,
        dns,
        &mut |_, _, _| {},
        &mut None,
        services,
    )
    .await
}

pub(super) async fn prepare_tracking(
    paths: &[String],
    candidate: config::ConfigCandidate,
    previous: Option<&DnsRegistry>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::control::runtime::ControlService>,
    services: PreparationServices<'_>,
) -> io::Result<PreparedServers> {
    let previous_servers = services.previous_servers;
    let tags = candidate.managed_access_tags()?;
    let managed_inbounds =
        stage_managed_inbounds(services.resources, previous_servers, tags.as_deref())?;
    let configs = candidate.configs.clone();
    let mut cache_lease =
        previous_servers.and_then(|previous| previous.services.cache_lease.clone());
    let sources = services.sources(&mut cache_lease);
    let retained = previous.map_or(&[][..], DnsRegistry::forbidden_ranges);
    let mode = preparation::CandidateMode::Runtime;
    let (mut validated, snapshot, memory) =
        load_candidate(paths, configs, discovered, mode, retained, sources).await?;
    let pending = services.control(&mut validated, control, previous).await?;
    let factory = services.factory();
    let mut parts = components(&factory, &mut validated, previous, previous_servers).await?;
    let generation = generation_for(
        pending,
        &mut validated,
        &mut parts,
        &factory,
        managed_inbounds,
    )?;
    let runtime = services.runtime(&validated, cache_lease, snapshot, memory)?;
    Ok(services.servers(validated, candidate, runtime, generation, parts))
}
async fn components<'a, 'b>(
    factory: &'a ClientTransportFactory<'b>,
    validated: &mut ValidatedConfigs,
    previous: Option<&'a DnsRegistry>,
    previous_servers: Option<&'a PreparedServers>,
) -> io::Result<Components<'a, 'b>> {
    let mut process = ProcessPreparation {
        factory,
        previous_dns: previous,
        previous_servers,
    };
    let parts = preparation::prepare_process(&mut process, validated).await?;
    if let Some(previous) = previous {
        parts.dns.stage_new_fake_pools(previous);
    }
    Ok(parts)
}
impl PreparationServices<'_> {
    fn sources<'a>(
        &'a self,
        cache_lease: &'a mut Option<Arc<CacheLease>>,
    ) -> CandidateServices<'a> {
        CandidateServices {
            previous_servers: self.previous_servers,
            browser: self.browser,
            egress: self.egress,
            clock: self.security.clock(),
            cache_lease,
            resources: self.resources,
            workers: self.workers,
        }
    }
    fn factory(&self) -> ClientTransportFactory<'_> {
        ClientTransportFactory::new(
            self.resources,
            self.workers,
            self.security.clock(),
            self.egress,
        )
    }
    async fn control(
        &self,
        validated: &mut ValidatedConfigs,
        control: &mut Option<ControlService>,
        previous: Option<&DnsRegistry>,
    ) -> io::Result<PendingGeneration> {
        self.network.validate(&validated.configs)?;
        apply_managed_tun_defaults(&mut validated.configs);
        initialize_controller(control, validated, previous.is_some())?;
        let control_generation = match control {
            Some(control) => Some(control.runtime.prepare(validated).await?),
            None => None,
        };
        if let Some(previous) = previous {
            validated
                .protect_packet_tunnels_from_synthetic(previous.synthetic_ranges())
                .and_then(|_| validated.validate_network_endpoints(previous.forbidden_ranges()))
                .map_err(retained_guard)?;
        }
        Ok(control_generation)
    }
    fn runtime(
        &self,
        validated: &ValidatedConfigs,
        cache_lease: Option<Arc<CacheLease>>,
        snapshot: Vec<Config>,
        memory: crate::rule_set::MemorySources,
    ) -> io::Result<GenerationResources> {
        #[cfg(not(unix))]
        let _ = (snapshot, memory);
        Ok(GenerationResources {
            ntp: crate::ntp::Prepared::new(
                validated.ntp.clone(),
                self.previous_servers.map(|previous| &previous.services.ntp),
            ),
            #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
            capture: self.network.capture_attachment(),
            cache_lease: cache_lease.clone(),
            #[cfg(unix)]
            remote_rules: self.refresh(validated, cache_lease, snapshot, memory)?,
            #[cfg(unix)]
            tun_fds: retained_fds(validated, self.previous_servers),
        })
    }
    #[cfg(unix)]
    fn refresh(
        &self,
        validated: &ValidatedConfigs,
        cache_lease: Option<Arc<CacheLease>>,
        snapshot: Vec<Config>,
        memory: crate::rule_set::MemorySources,
    ) -> io::Result<crate::rule_updater::Refresh> {
        crate::rule_updater::Refresh::for_process(
            snapshot,
            &validated.remote_rules,
            memory,
            self.previous_servers
                .map(|servers| &servers.services.remote_rules),
            crate::rule_updater::RefreshOptions {
                cache_lease,
                browser: self.browser.clone(),
            },
        )
    }
    fn servers(
        &self,
        validated: ValidatedConfigs,
        candidate: config::ConfigCandidate,
        services: GenerationResources,
        generation: Option<Arc<Generation>>,
        parts: Components<'_, '_>,
    ) -> PreparedServers {
        PreparedServers {
            accepted_configs: candidate.configs,
            config_source: candidate.source,
            file_source: None,
            browser: self.browser.clone(),
            egress: self.egress.clone(),
            security: self.security.clone(),
            resources: self.resources.clone(),
            workers: self.workers,
            services,
            generation,
            certificates: parts.certificates,
            validated,
            dns: parts.dns,
            tcp: TcpListeners::default(),
            #[cfg(any(unix, windows))]
            wireguard: parts.wireguard,
        }
    }
}
fn retained_guard(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{error}; guard retained from the running configuration until restart"),
    )
}
fn stage_managed_inbounds(
    resources: &resources::ResourceScope,
    previous: Option<&PreparedServers>,
    tags: Option<&[config::ValidatedInboundTag]>,
) -> io::Result<Option<Arc<crate::inbound_access::ScopedInboundAccess>>> {
    use crate::inbound_access::ScopedInboundAccess;
    let old = previous.and_then(|servers| servers.generation.as_ref()?.managed_inbounds.as_deref());
    if previous.is_some() && old.is_some() != tags.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "changing managed access mode requires restart",
        ));
    }
    Ok(tags.map(|tags| {
        Arc::new(ScopedInboundAccess::stage(
            resources.inbound_access(),
            old,
            tags.iter().map(config::ValidatedInboundTag::as_str),
        ))
    }))
}

fn generation_for(
    control_generation: PendingGeneration,
    validated: &mut ValidatedConfigs,
    parts: &mut Components<'_, '_>,
    factory: &ClientTransportFactory<'_>,
    managed_inbounds: Option<Arc<crate::inbound_access::ScopedInboundAccess>>,
) -> io::Result<Option<Arc<Generation>>> {
    let (Some((id, rules)), Some(catalog)) = (control_generation, validated.catalog.take()) else {
        if managed_inbounds.is_some() {
            return Err(io::Error::other(
                "tagged managed inbounds require a controller generation",
            ));
        }
        return Ok(None);
    };
    let dns = &mut parts.dns;
    let leaf_udp_support = crate::clash_api::dto::leaf_udp_support(&catalog);
    let generation = std::sync::Arc::new(crate::control::runtime::Generation {
        id,
        managed_inbounds,
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        wireguard_servers: parts.wireguard.server_directory(),
        catalog,
        rules,
        leaf_udp_support,
        probes: crate::control::probes::ProbeState::for_workers(
            dns.get_for_probes(),
            dns.forbidden_ranges().to_vec(),
            factory,
        ),
    });
    crate::clash_api::json_bytes(&crate::clash_api::dto::proxies(&generation))?;
    Ok(Some(generation))
}
#[cfg(unix)]
fn retained_fds(
    validated: &ValidatedConfigs,
    previous_servers: Option<&PreparedServers>,
) -> GenerationTunFds {
    validated
        .configs
        .iter()
        .filter_map(|config| {
            let ResolvedConfig::TunServer(tun) = config else {
                return None;
            };
            let fd = tun.device_fd?;
            Some((fd, previous_servers?.services.tun_fds.get(&fd)?.clone()))
        })
        .collect()
}
