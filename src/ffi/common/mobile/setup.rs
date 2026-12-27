use super::*;
pub(in crate::ffi::common) async fn prepare_config(
    config_json: Cow<'_, str>,
    attached_tun: bool,
) -> io::Result<(Arc<ConfigSource>, crate::config::ValidatedConfigs)> {
    check_config_size(config_json.len())?;
    let source = crate::config::ConfigCandidate::embedded(config_json.into_owned()).await?;
    let candidate = crate::config::ConfigCandidate::from_active_source(source.clone()).await?;
    let validated = validate_candidate(candidate.configs, attached_tun).await?;
    Ok((source, validated))
}

pub(in crate::ffi::common) async fn validate_candidate(
    configs: Vec<Config>,
    attached_tun: bool,
) -> io::Result<crate::config::ValidatedConfigs> {
    let mut configs = configs;
    check_remote(&mut configs)?;
    let (configs, pem_count) = convert_cert_paths(configs).await?;
    if pem_count > 0 {
        info!("Loaded {} PEM files", pem_count);
    }

    compile(configs, attached_tun && supports_attached()).await
}
fn check_remote(configs: &mut [Config]) -> io::Result<()> {
    let mut remote_refresh = configs
        .iter()
        .any(|config| matches!(config, Config::GlobalSettings(settings) if settings.rule_cache_dir.is_some()));
    if !remote_refresh {
        crate::rule_set::visit_sources(configs, &mut |source| {
            remote_refresh |= source.parsed_url()?.is_some();
            Ok(())
        })?;
    }
    if remote_refresh {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "remote rule refresh requires the process runtime and is not supported by FFI",
        ));
    }
    Ok(())
}
fn supports_attached() -> bool {
    cfg!(any(
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))
}
async fn compile(
    configs: Vec<Config>,
    attached_tun: bool,
) -> io::Result<crate::config::ValidatedConfigs> {
    let validated = crate::config::blocking_compile(move || {
        crate::config::compile_session(
            configs,
            None,
            crate::config::CompileOptions {
                attached_tun,
                workers: MOBILE_WORKERS,
                browser: &crate::xhttp::browser::Dialer::Native,
                embedded: true,
            },
        )
    })
    .await?;
    validated.validate_ffi_support()?;
    Ok(validated)
}
pub(in crate::ffi::common) fn validate_mobile_tun(
    configs: &[ResolvedConfig],
    attached_tun: bool,
) -> std::io::Result<usize> {
    let mut tuns = configs
        .iter()
        .enumerate()
        .filter_map(|(index, config)| match config {
            ResolvedConfig::TunServer(tun) => Some((index, tun)),
            ResolvedConfig::Server(_) => None,
        });
    let (index, tun) = tuns.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "No TUN config found")
    })?;
    check_tun(tun, attached_tun)?;
    if tuns.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Multiple TUN configs found - only one is allowed for mobile",
        ));
    }
    report_tun(tun);
    Ok(index)
}

fn report_tun(tun: &crate::config::ResolvedTunConfig) {
    info!(
        "Mobile TUN config: mtu={}, tcp={}, udp={}, icmp={}",
        tun.mtu, tun.tcp_enabled, tun.udp_enabled, tun.icmp_enabled
    );
}
fn check_tun(tun: &crate::config::ResolvedTunConfig, attached_tun: bool) -> io::Result<()> {
    if !attached_tun && tun.device_fd.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TUN config missing device_fd - must be injected by caller",
        ));
    }
    Ok(())
}
fn split_listeners(
    mut configs: Vec<ResolvedConfig>,
    tun_index: usize,
) -> (
    crate::config::ResolvedTunConfig,
    Vec<crate::config::ResolvedServerConfig>,
) {
    // Resource preparation updates listener settings without reordering the entries.
    let ResolvedConfig::TunServer(tun) = configs.remove(tun_index) else {
        unreachable!("validated mobile TUN index");
    };
    let servers = configs
        .into_iter()
        .filter_map(|config| match config {
            ResolvedConfig::Server(server) => Some(server),
            ResolvedConfig::TunServer(_) => None,
        })
        .collect();
    (tun, servers)
}
struct PreparedRuntime {
    live: live::Session,
    resources: Arc<crate::resources::ResourceScope>,
    config: crate::config::ValidatedConfigs,
    tun_index: usize,
    certificates: crate::certificates::Registry,
    dns: crate::dns::DnsRegistry,
    #[cfg(unix)]
    wireguard: crate::wireguard::Prepared,
    _reporter: crate::resources::ResourceReporter,
}

pub(super) async fn prepare_runtime(
    config_json: Cow<'_, str>,
    attached_tun: bool,
    security: Security,
) -> std::io::Result<MobileSession> {
    let Security {
        security,
        runtime_scope,
        egress,
    } = security;
    let transport =
        ClientTransportFactory::new(&runtime_scope, MOBILE_WORKERS, security.clock(), &egress);
    let prepared = prepare(config_json, attached_tun, &transport).await?;
    drop(runtime_scope);
    Ok(prepared.session(security, egress))
}
async fn prepare(
    config_json: Cow<'_, str>,
    attached_tun: bool,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<PreparedRuntime> {
    let (source, mut validated) = prepare_config(config_json, attached_tun).await?;
    let tun_index = validate_mobile_tun(&validated.configs, attached_tun)?;
    let live = live::Session::new(source, attached_tun, &mut validated)?;
    crate::dns::check_interception(
        &validated.configs,
        &validated.dns_groups,
        transport.egress(),
    )
    .await?;

    prepare_resources(live, validated, tun_index, transport).await
}
async fn prepare_resources(
    live: live::Session,
    mut validated: crate::config::ValidatedConfigs,
    tun_index: usize,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<PreparedRuntime> {
    let resources = transport.resources();
    crate::resources::designate_snapshot(resources);
    let ready =
        preparation::prepare_mobile(&mut MobilePreparation(transport), &mut validated).await?;
    let resources = resources.clone();
    Ok(PreparedRuntime {
        live,
        resources,
        config: validated,
        tun_index,
        certificates: ready.resources.certificates,
        dns: ready.resources.dns,
        #[cfg(unix)]
        wireguard: ready.resources.wireguard,
        _reporter: ready.reporter,
    })
}
impl PreparedRuntime {
    fn session(self, security: ServerSecurity, egress: EgressSockets) -> MobileSession {
        let running = MobileRunning::new(&self.dns);
        let (tun_config, servers) = split_listeners(self.config.configs, self.tun_index);
        let prepared = MobilePrepared {
            runtime: MobileResources {
                routes: self.live.routes.clone(),
                security,
                resources: self.resources,
                certificates: self.certificates,
                dns: self.dns,
                #[cfg(unix)]
                wireguard: self.wireguard,
                _reporter: self._reporter,
            },
            ntp: self.config.ntp,
            catalog: self.config.catalog,
            servers,
        };
        MobileSession::new(self.live, prepared, running, tun_config, egress)
    }
}
struct MobilePreparation<'a, 'transport>(&'a ClientTransportFactory<'transport>);

impl preparation::Resources for MobilePreparation<'_, '_> {
    type Config = crate::config::ValidatedConfigs;
    #[cfg(unix)]
    type WireGuard = crate::wireguard::Prepared;
    #[cfg(not(unix))]
    type WireGuard = ();
    type Certificates = crate::certificates::Registry;
    type Dns = DnsRegistry;
    type Error = std::io::Error;

    async fn prepare_wireguard(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::WireGuard> {
        #[cfg(unix)]
        {
            crate::wireguard::Prepared::for_workers(config, &[], self.0).await
        }
        #[cfg(not(unix))]
        {
            let _ = config;
            Ok(())
        }
    }

    async fn prepare_certificates(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::Certificates> {
        crate::certificates::Registry::prepare_with_retiring_at(config, None, &[], self.0).await
    }
}

impl preparation::MobileInitial for MobilePreparation<'_, '_> {
    type Reporter = crate::resources::ResourceReporter;

    fn configure_own_scope(&mut self, config: &Self::Config) -> std::io::Result<()> {
        self.0.resources().configure(config.global_limits)
    }

    fn start_reporter(&mut self) -> Self::Reporter {
        crate::resources::ResourceReporter::start(self.0.resources())
    }

    async fn prepare_mobile_dns(
        &mut self,
        config: &mut Self::Config,
    ) -> std::io::Result<Self::Dns> {
        let endpoints: Vec<_> = crate::config::tun_endpoint_ips(&config.configs).collect();
        let protect_endpoints = config.configs.iter().any(
            |entry| matches!(entry, ResolvedConfig::TunServer(tun) if tun.dns_hijack == Some(true)),
        );
        DnsRegistry::prepare_validated(
            config,
            None,
            crate::dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            self.0,
        )
        .await
    }
}
