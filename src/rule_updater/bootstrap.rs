use super::{CacheLease, RefreshOptions, Transfer, http, load_cached, save_cache};
use crate::config::{Config, GlobalLimits};
use crate::rule_set::{MemorySources, ResolvedRuleSource, RuleSource};

use crate::dns::DnsRegistry;
use crate::tcp::chain_builder::ClientTransportFactory;
use std::io;
pub(crate) async fn prepare(
    configs: Vec<Config>,
    retained_ranges: &[ipnetwork::IpNetwork],
    previous: MemorySources,
    factory: &ClientTransportFactory<'_>,
    options: RefreshOptions,
) -> io::Result<(Vec<Config>, MemorySources)> {
    let mut prepared =
        crate::config::blocking_compile(move || Prepared::load(configs, previous, options)).await?;
    if !prepared.missing.is_empty() {
        let dns = DnsRegistry::for_rule_bootstrap_with_workers(
            &prepared.configs,
            retained_ranges,
            prepared.global,
            factory,
        )?;
        prepared.fetch_all(&dns).await?;
    }
    Ok((prepared.configs, prepared.cache.memory))
}
struct Prepared {
    configs: Vec<Config>,
    missing: Vec<ResolvedRuleSource>,
    global: GlobalLimits,
    cache: Cache,
}
impl Prepared {
    fn load(
        mut configs: Vec<Config>,
        previous: MemorySources,
        options: RefreshOptions,
    ) -> io::Result<Self> {
        let mut cache = Cache::new(&configs, options.cache_lease)?;
        let sources = crate::rule_set::remote_sources(&mut configs)?;
        cache.retain(&sources, &previous)?;
        let missing = cache.read_files(sources, &previous)?;
        let (global, missing) = if missing.is_empty() {
            (Default::default(), Vec::new())
        } else {
            crate::config::validate_rule_bootstrap_with_browser(
                &configs,
                missing,
                &options.browser,
            )?
        };
        Ok(Self {
            configs,
            missing,
            global,
            cache,
        })
    }
    async fn fetch_all(&mut self, dns: &DnsRegistry) -> io::Result<()> {
        for source in &self.missing {
            Self::check(source, dns).await.map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("rule bootstrap {}: {error}", source.path.display()),
                )
            })?;
        }
        let transfer = Transfer::new(dns, self.global);
        for source in &self.missing {
            self.cache.download(source, &transfer).await?;
        }
        Ok(())
    }
    async fn check(source: &ResolvedRuleSource, dns: &DnsRegistry) -> io::Result<()> {
        let download = source.download.as_ref().expect("remote source checked");
        let url = source.parsed_url()?.expect("remote source checked");
        http::validate_literal_endpoints(&url, download, dns)?;
        dns.rule_bootstrap(&download.bootstrap_url).await?;
        Ok(())
    }
}
struct Cache {
    memory: MemorySources,
    budget: crate::rules::Compiler,
    persistent: bool,
    lease: Option<std::sync::Arc<CacheLease>>,
}
impl Cache {
    fn new(configs: &[Config], lease: Option<std::sync::Arc<CacheLease>>) -> io::Result<Self> {
        Ok(Self {
            memory: MemorySources::new(),
            budget: crate::rules::Compiler::default(),
            persistent: crate::rule_set::cache_directory(configs)?.is_some(),
            lease,
        })
    }
    fn retain(&mut self, sources: &[RuleSource], previous: &MemorySources) -> io::Result<()> {
        // All retained indexes constrain cache decoding, regardless of path order.
        for source in sources {
            if let Some(loaded) = previous.get(&source.path)
                && loaded.matches(source)?
            {
                self.budget.charge(loaded.retained_bytes(), 0)?;
                self.memory.insert(source.path.clone(), loaded.clone());
            }
        }
        Ok(())
    }
    fn read_files(
        &mut self,
        sources: Vec<RuleSource>,
        previous: &MemorySources,
    ) -> io::Result<Vec<RuleSource>> {
        let mut missing = Vec::new();
        for source in sources {
            if self.memory.contains_key(&source.path) {
                continue;
            }
            if self.persistent && !previous.contains_key(&source.path) && self.read(&source)? {
                continue;
            }
            missing.push(source);
        }
        Ok(missing)
    }
    fn read(&mut self, source: &RuleSource) -> io::Result<bool> {
        match load_cached(source, self.lease.as_deref(), self.budget.charged_bytes()) {
            Ok(loaded) => {
                self.budget.charge(loaded.retained_bytes(), 0)?;
                self.memory.insert(source.path.clone(), loaded);
                Ok(true)
            }
            Err(error) => {
                log::warn!(
                    "Remote rule cache unavailable for {}: {error}; fetching fresh rules",
                    source.path.display()
                );
                Ok(false)
            }
        }
    }
    async fn download(
        &mut self,
        source: &ResolvedRuleSource,
        transfer: &Transfer<'_>,
    ) -> io::Result<()> {
        log::info!("Bootstrapping remote rules {}", source.path.display());
        let downloaded = transfer
            .download_source(
                source,
                None,
                &mut http::DownloadState::default(),
                self.budget.charged_bytes(),
            )
            .await
            .map_err(|error| {
                let path = source.path.display();
                io::Error::new(
                    error.kind(),
                    format!("rule bootstrap {path}: {error}; no direct fallback"),
                )
            })?;
        self.store(source, downloaded).await
    }
    async fn store(
        &mut self,
        source: &ResolvedRuleSource,
        downloaded: super::Downloaded,
    ) -> io::Result<()> {
        let digest = downloaded.loaded.digest;
        let retained_bytes = downloaded.loaded.retained_bytes();
        self.memory.insert(source.path.clone(), downloaded.loaded);
        self.budget.charge(retained_bytes, 0)?;
        if self.persistent {
            save_cache(source, downloaded.bytes, digest, self.lease.clone()).await;
        }
        Ok(())
    }
}
