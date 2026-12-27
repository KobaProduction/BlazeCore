//! Candidate source discovery, validation and cache acquisition.
use super::*;
type Loaded = (
    ValidatedConfigs,
    Vec<Config>,
    crate::rule_set::MemorySources,
);

pub(super) async fn validate(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    workers: WorkerCount,
    browser: &Dialer,
    resources: &Arc<resources::ResourceScope>,
) -> io::Result<ValidatedConfigs> {
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let services = CandidateServices {
        previous_servers: None,
        browser,
        egress: &EgressSockets::Standalone,
        clock: &clock,
        cache_lease: &mut None,
        resources,
        workers,
    };
    let mode = preparation::CandidateMode::Check;
    load_candidate(paths, configs, discovered, mode, &[], services)
        .await
        .map(|(validated, _, _)| validated)
}

pub(super) struct CandidateServices<'a> {
    pub(super) previous_servers: Option<&'a PreparedServers>,
    pub(super) browser: &'a Dialer,
    pub(super) egress: &'a EgressSockets,
    pub(super) clock: &'a Arc<crate::clock::RuntimeClock>,
    pub(super) cache_lease: &'a mut Option<std::sync::Arc<CacheLease>>,
    pub(super) resources: &'a std::sync::Arc<resources::ResourceScope>,
    pub(super) workers: WorkerCount,
}

struct ProcessCandidateSources<'a> {
    cache_lease: &'a mut Option<Arc<CacheLease>>,
    #[cfg(unix)]
    factory: ClientTransportFactory<'a>,
    #[cfg(unix)]
    browser: &'a Dialer,
    #[cfg(unix)]
    previous_servers: Option<&'a PreparedServers>,
    #[cfg(unix)]
    retained_ranges: &'a [ipnetwork::IpNetwork],
}

impl preparation::CandidateSources for ProcessCandidateSources<'_> {
    type Configs = Vec<Config>;
    type Memory = crate::rule_set::MemorySources;
    type CacheDirectory = PathBuf;
    type Error = io::Error;

    fn has_cache_lease(&self) -> bool {
        self.cache_lease.is_some()
    }

    async fn acquire_cache_lease(&mut self, directory: PathBuf) -> io::Result<()> {
        #[cfg(unix)]
        {
            *self.cache_lease = Some(Arc::new(
                tokio::task::spawn_blocking(move || {
                    crate::rule_updater::create_cache_directory(&directory)?;
                    crate::rule_updater::cache_lease(&directory)
                })
                .await
                .map_err(io::Error::other)??,
            ));
        }
        #[cfg(not(unix))]
        let _ = directory;
        Ok(())
    }

    async fn convert_certificate_paths(&mut self, configs: Vec<Config>) -> io::Result<Vec<Config>> {
        config::convert_cert_paths(configs)
            .await
            .map(|(configs, _)| configs)
    }

    async fn bootstrap_rules(
        &mut self,
        configs: Vec<Config>,
    ) -> io::Result<(Vec<Config>, Self::Memory)> {
        #[cfg(unix)]
        {
            crate::rule_updater::bootstrap_for_workers(
                configs,
                self.retained_ranges,
                self.previous_servers
                    .map(|previous| previous.services.remote_rules.memory.clone())
                    .unwrap_or_default(),
                &self.factory,
                crate::rule_updater::RefreshOptions {
                    cache_lease: self.cache_lease.clone(),
                    browser: self.browser.clone(),
                },
            )
            .await
        }
        #[cfg(not(unix))]
        Ok((configs, Self::Memory::new()))
    }

    fn has_memory_sources(&self, memory: &Self::Memory) -> bool {
        !memory.is_empty()
    }
}
pub(super) async fn load_candidate(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    mode: preparation::CandidateMode,
    retained_ranges: &[ipnetwork::IpNetwork],
    services: CandidateServices<'_>,
) -> io::Result<Loaded> {
    compile(paths, configs, discovered, mode, retained_ranges, services)
        .await
        .map_err(|error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("Could not validate config files {paths:?}: {error}"),
            )
        })
}
async fn compile(
    paths: &[String],
    mut configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    mode: preparation::CandidateMode,
    retained_ranges: &[ipnetwork::IpNetwork],
    services: CandidateServices<'_>,
) -> io::Result<Loaded> {
    let expected_cache_dir = services.expected_cache_dir();
    let files = discover(&mut configs, paths, discovered, expected_cache_dir)?;
    let (browser, workers, egress) = (services.browser, services.workers, services.egress);
    let mut sources = sources(services, retained_ranges);
    let inputs =
        preparation::prepare_candidate_sources(&mut sources, mode, configs, files.cache_dir)
            .await?;
    let snapshot = inputs.snapshot.unwrap_or_default();
    let mut validated = config::compile_for_runtime(
        inputs.configs,
        inputs.compiler_memory,
        false,
        workers,
        browser.clone(),
    )
    .await?;
    validated.reload_files = files.dependencies;
    validate_resources(validated, snapshot, inputs.memory, egress).await
}
impl CandidateServices<'_> {
    fn expected_cache_dir(&self) -> Option<&Option<PathBuf>> {
        self.previous_servers
            .map(|previous| &previous.validated.rule_cache_dir)
    }
}
struct CandidateFiles {
    cache_dir: Option<PathBuf>,
    dependencies: Vec<PathBuf>,
}

fn discover(
    configs: &mut [Config],
    paths: &[String],
    discovered: &mut DiscoverDependencies<'_>,
    expected_cache_dir: Option<&Option<PathBuf>>,
) -> io::Result<CandidateFiles> {
    let cache_dir = crate::rule_set::cache_directory(configs)?;
    let mut dependencies = crate::rule_set::dependencies(configs)?;
    let mut recovery_dependencies = config::pem_candidate_dependencies(configs)?;
    dependencies.extend(config::pem_reload_dependencies(configs)?);
    recovery_dependencies.retain(|path| !dependencies.contains(path));
    discovered(
        &dependencies,
        &recovery_dependencies,
        expected_cache_dir.unwrap_or(&cache_dir).as_deref(),
    );
    let config_files: Vec<_> = paths.iter().map(PathBuf::from).collect();
    crate::rule_set::validate_remote_paths(configs, &config_files)?;
    validate_cache(&cache_dir, expected_cache_dir)?;
    Ok(CandidateFiles {
        cache_dir,
        dependencies,
    })
}

fn validate_cache(
    cache_dir: &Option<PathBuf>,
    expected_cache_dir: Option<&Option<PathBuf>>,
) -> io::Result<()> {
    if let Some(expected) = expected_cache_dir
        && cache_dir != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "changing rule_cache_dir requires a restart",
        ));
    }
    Ok(())
}
fn sources<'a>(
    services: CandidateServices<'a>,
    retained_ranges: &'a [ipnetwork::IpNetwork],
) -> ProcessCandidateSources<'a> {
    #[cfg(not(unix))]
    let _ = retained_ranges;
    #[cfg(not(unix))]
    let _ = (services.clock, services.resources);
    ProcessCandidateSources {
        cache_lease: services.cache_lease,
        #[cfg(unix)]
        factory: ClientTransportFactory::new(
            services.resources,
            services.workers,
            services.clock,
            services.egress,
        ),
        #[cfg(unix)]
        browser: services.browser,
        #[cfg(unix)]
        previous_servers: services.previous_servers,
        #[cfg(unix)]
        retained_ranges,
    }
}
async fn validate_resources(
    validated: ValidatedConfigs,
    snapshot: Vec<Config>,
    memory: crate::rule_set::MemorySources,
    egress: &EgressSockets,
) -> io::Result<Loaded> {
    let egress = egress.clone();
    tokio::task::spawn_blocking(move || {
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(&validated, &egress)?;
        }
        Ok((validated, snapshot, memory))
    })
    .await
    .map_err(io::Error::other)?
}
