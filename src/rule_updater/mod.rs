//! Delivery of immutable rules, with optional persistent caching.
mod bootstrap;
mod http;
mod install;

use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{Config, GlobalLimits, ValidatedConfigs};
use crate::dns::DnsRegistry;
use crate::rule_set::{MemorySource, MemorySources, ResolvedRuleSource, RuleSource};
use crate::rules::invalid;
use crate::tcp::chain_builder::ClientTransportFactory;
#[cfg(test)]
use crate::thread_util::WorkerCount;
use crate::xhttp::browser::Dialer;
use install::Install;
use tokio::time::{Instant, timeout};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Limits {
    connect: Duration,
    idle: Duration,
    overall: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            idle: Duration::from_secs(10),
            overall: Duration::from_secs(120),
        }
    }
}

pub(crate) use bootstrap::prepare as bootstrap_for_workers;

#[cfg(test)]
async fn bootstrap(
    configs: Vec<Config>,
    retained_ranges: &[ipnetwork::IpNetwork],
    previous: MemorySources,
    lease: Option<Arc<CacheLease>>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<(Vec<Config>, MemorySources)> {
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &crate::socket_util::EgressSockets::Standalone,
    );
    bootstrap_for_workers(
        configs,
        retained_ranges,
        previous,
        &factory,
        RefreshOptions {
            cache_lease: lease,
            ..Default::default()
        },
    )
    .await
}
pub(crate) use install::{CacheLease, cache_file, cache_lease, create_cache_directory};

struct Downloaded {
    bytes: Vec<u8>,
    loaded: Arc<MemorySource>,
}

struct Transfer<'a> {
    dns: &'a DnsRegistry,
    global: GlobalLimits,
    limits: Limits,
}
impl<'a> Transfer<'a> {
    fn new(dns: &'a DnsRegistry, global: GlobalLimits) -> Self {
        Self {
            dns,
            global,
            limits: Limits::default(),
        }
    }
    async fn fetch(
        &self,
        source: &ResolvedRuleSource,
        state: &mut http::DownloadState,
    ) -> io::Result<(Vec<u8>, blake3::Hash)> {
        crate::control::url_test::BACKGROUND
            .scope(
                (),
                timeout(
                    self.limits.overall,
                    http::download(source, self.dns, self.global, self.limits, state),
                ),
            )
            .await
            .map_err(|_| invalid("overall rule download deadline exceeded"))?
    }
    async fn download_source(
        &self,
        source: &ResolvedRuleSource,
        previous: Option<&Arc<MemorySource>>,
        state: &mut http::DownloadState,
        retained_bytes: usize,
    ) -> io::Result<Downloaded> {
        let (bytes, digest) = self.fetch(source, state).await?;
        if let Some(previous) = previous
            && previous.digest == digest
            && previous.matches(source)?
        {
            let loaded = previous.clone();
            return Ok(Downloaded { bytes, loaded });
        }
        let source = source.clone();
        crate::config::blocking_compile(move || {
            let loaded = crate::rule_set::load_memory(&source, &bytes, digest, retained_bytes)
                .map_err(|_| invalid("download failed BlazeCore rule validation"))?;
            Ok(Downloaded {
                bytes,
                loaded: Arc::new(loaded),
            })
        })
        .await
    }
}

fn load_cached<C>(
    source: &RuleSource<C>,
    lease: Option<&CacheLease>,
    retained_bytes: usize,
) -> io::Result<Arc<MemorySource>> {
    let file = cache_file(&source.path, lease)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_BYTES {
        return Err(invalid("rule source input exceeds 64 MiB"));
    }
    let interval = source.interval()?;
    let age = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .unwrap_or(interval);
    let bytes = read_cache(file, metadata.len())?;
    let mut loaded =
        crate::rule_set::load_memory(source, &bytes, blake3::hash(&bytes), retained_bytes)?;
    let now = std::time::Instant::now();
    loaded.updated = now.checked_sub(age).unwrap_or(now - interval);
    Ok(Arc::new(loaded))
}
fn read_cache(file: std::fs::File, length: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(length + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(invalid("rule cache changed while reading"));
    }
    Ok(bytes)
}
async fn save_cache<C>(
    source: &RuleSource<C>,
    bytes: Vec<u8>,
    digest: blake3::Hash,
    lease: Option<Arc<CacheLease>>,
) {
    if let Err(error) = Install::save(&source.path, bytes, digest, lease).await {
        log::warn!(
            "Remote rule cache not saved for {}: {error}; validated rules remain available in memory",
            source.path.display()
        );
    }
}

#[cfg(test)]
async fn validate_memory(
    configs: Vec<Config>,
    memory: MemorySources,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<ValidatedConfigs> {
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &crate::socket_util::EgressSockets::Standalone,
    );
    validate_memory_for_workers(configs, memory, &factory, Dialer::Native).await
}

async fn validate_memory_for_workers(
    configs: Vec<Config>,
    memory: MemorySources,
    factory: &ClientTransportFactory<'_>,
    browser: Dialer,
) -> io::Result<ValidatedConfigs> {
    let validated = crate::config::compile_for_runtime(
        configs,
        Some(memory),
        false,
        factory.workers(),
        browser,
    )
    .await
    .map_err(validation_error)?;
    let egress = factory.egress().clone();
    tokio::task::spawn_blocking(move || {
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(&validated, &egress)?;
        }
        Ok(validated)
    })
    .await
    .map_err(io::Error::other)?
}
fn validation_error(error: io::Error) -> io::Error {
    invalid(format!(
        "download rejected by whole configuration validation: {error}"
    ))
}
struct Scheduled {
    identity: serde_json::Value,
    source: ResolvedRuleSource,
    due: Instant,
    failures: u32,
    download: http::DownloadState,
}

#[derive(Clone, Default)]
pub(crate) struct RefreshOptions {
    pub(crate) cache_lease: Option<Arc<CacheLease>>,
    pub(crate) browser: Dialer,
}
struct RefreshContext<'a> {
    configs: &'a [Config],
    transfer: Transfer<'a>,
    options: RefreshOptions,
}
fn retained_budget(memory: &MemorySources, source: &ResolvedRuleSource) -> io::Result<usize> {
    let mut budget = crate::rules::Compiler::default();
    for (path, loaded) in memory.iter() {
        if path != &source.path {
            budget.charge(loaded.retained_bytes(), 0)?;
        }
    }
    Ok(budget.charged_bytes())
}
impl RefreshContext<'_> {
    async fn validate(
        &self,
        memory: &MemorySources,
        source: &ResolvedRuleSource,
        loaded: &Arc<MemorySource>,
    ) -> io::Result<()> {
        let mut candidate = memory.clone();
        candidate.insert(source.path.clone(), loaded.clone());
        validate_memory_for_workers(
            self.configs.to_vec(),
            candidate,
            &self.transfer.dns.client_transports(),
            self.options.browser.clone(),
        )
        .await?;
        Ok(())
    }
    async fn refresh_source(
        self,
        source: &ResolvedRuleSource,
        memory: &mut MemorySources,
        state: &mut http::DownloadState,
    ) -> io::Result<bool> {
        let previous = memory.get(&source.path);
        let retained = retained_budget(memory, source)?;
        let Downloaded { bytes, loaded } = self
            .transfer
            .download_source(source, previous, state, retained)
            .await?;
        let changed = previous.is_none_or(|previous| !Arc::ptr_eq(previous, &loaded));
        if changed {
            self.validate(memory, source, &loaded).await?;
        }
        if crate::rule_set::cache_directory(self.configs)?.is_some() {
            // Identical downloads also retry persistence after a previous cache failure.
            save_cache(source, bytes, loaded.digest, self.options.cache_lease).await;
        }
        // Recovery may cancel this poll. Publish the in-memory rules together with the reload signal.
        if changed {
            memory.insert(source.path.clone(), loaded);
        }
        Ok(changed)
    }
}
impl Scheduled {
    fn new(
        source: &ResolvedRuleSource,
        previous: Option<&Refresh>,
        memory: &MemorySources,
    ) -> io::Result<Self> {
        let identity = serde_json::to_value(source)?;
        let prior = previous.and_then(|previous| {
            previous
                .scheduled
                .iter()
                .find(|item| item.source.path == source.path && item.identity == identity)
        });
        let due = Self::deadline(source, prior, memory)?;
        Ok(Self {
            identity,
            source: source.clone(),
            due,
            failures: prior.map_or(0, |item| item.failures),
            download: prior.map_or_else(http::DownloadState::default, |item| item.download.clone()),
        })
    }
    fn deadline(
        source: &ResolvedRuleSource,
        prior: Option<&Self>,
        memory: &MemorySources,
    ) -> io::Result<Instant> {
        let interval = source.interval()?;
        let due = if let Some(prior) = prior {
            prior.due
        } else if let Some(loaded) = memory.get(&source.path) {
            Instant::now() + interval.saturating_sub(loaded.updated.elapsed())
        } else {
            return Err(invalid("remote rules unavailable in memory"));
        };
        Ok(due)
    }
    fn reschedule(&mut self, result: io::Result<bool>) -> bool {
        self.set_delay(&result);
        match result {
            Ok(changed) => {
                log::info!(
                    "Remote rules {}: {}",
                    if changed { "updated" } else { "unchanged" },
                    self.source.path.display()
                );
                changed
            }
            Err(error) => {
                log::warn!(
                    "Remote rules retained for {}: {error}",
                    self.source.path.display()
                );
                false
            }
        }
    }
    fn set_delay(&mut self, result: &io::Result<bool>) {
        let interval = self.source.interval().expect("validated interval");
        let delay = match result {
            Ok(_) => {
                self.failures = 0;
                interval
            }
            Err(_) => {
                self.failures = (self.failures + 1).min(10);
                Duration::from_secs(5 * (1u64 << self.failures))
                    .min(interval)
                    .min(Duration::from_secs(3600))
            }
        };
        let jitter = 0.9 + rand::random::<f64>() * 0.2;
        self.due = Instant::now() + delay.mul_f64(jitter);
    }
}

/// Polled by the process select loop. Dropping that future cancels the HTTP
/// connection and removes its stage; no detached task retains a generation.
pub(crate) struct Refresh {
    configs: Vec<Config>,
    scheduled: Vec<Scheduled>,
    pub(crate) memory: MemorySources,
    options: RefreshOptions,
}

impl Refresh {
    #[cfg(test)]
    pub(crate) fn new(
        configs: Vec<Config>,
        sources: &[ResolvedRuleSource],
        memory: MemorySources,
        previous: Option<&Self>,
        cache_lease: Option<Arc<CacheLease>>,
    ) -> io::Result<Self> {
        Self::for_process(
            configs,
            sources,
            memory,
            previous,
            RefreshOptions {
                cache_lease,
                ..Default::default()
            },
        )
    }

    pub(crate) fn for_process(
        configs: Vec<Config>,
        sources: &[ResolvedRuleSource],
        memory: MemorySources,
        previous: Option<&Self>,
        options: RefreshOptions,
    ) -> io::Result<Self> {
        let mut scheduled = Vec::new();
        for source in sources {
            scheduled.push(Scheduled::new(source, previous, &memory)?);
        }
        Ok(Self {
            configs,
            scheduled,
            memory,
            options,
        })
    }

    pub(crate) async fn changed(&mut self, dns: &DnsRegistry, global: GlobalLimits) {
        loop {
            let Some(item) = self.scheduled.iter_mut().min_by_key(|item| item.due) else {
                std::future::pending::<()>().await;
                return;
            };
            tokio::time::sleep_until(item.due).await;
            let context = RefreshContext {
                configs: &self.configs,
                transfer: Transfer::new(dns, global),
                options: self.options.clone(),
            };
            let result = context
                .refresh_source(&item.source, &mut self.memory, &mut item.download)
                .await;
            if item.reschedule(result) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests;
