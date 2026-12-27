//! DNS resolver builder and registry.

use std::sync::Arc;
use std::time::Duration;

use ipnetwork::IpNetwork;
use rustc_hash::FxHashMap;

use super::context::{DnsContext, FakeDnsResolver};
use super::fake_ip::{FakeIpOptions, FakeIpPool};
use super::hosts::HostsResolver;
use super::real_only;
use super::runtime::RuntimeDns;
use super::system::SystemResolver;
use crate::config::{ExpandedDnsGroup, ExpandedDnsSpec, GlobalLimits, ResolvedDnsConfig};
use crate::dns::composite_resolver::CompositeResolver;
use crate::dns::hickory_resolver::{HickoryResolver, HickoryResolverOptions};
use crate::dns::parsed::{ParsedDnsServer, ParsedDnsServerEntry, ParsedDnsUrl};
use crate::option_util::NoneOrSome;
use crate::resolver::{
    CachingNativeResolver, RefreshPolicy, RefreshingResolver, Resolver, ResolverFactory,
    TimeoutResolver,
};
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;

mod bootstrap;
mod entries;
mod plans;
mod registry;
use bootstrap::build_native_bootstrap;
#[cfg(test)]
use entries::{build_plan, build_resolver};
#[cfg(test)]
use plans::build_hickory_resolver_group;
#[cfg(all(
    test,
    any(target_os = "android", target_os = "fuchsia", target_os = "linux")
))]
use plans::try_build_hickory_pool_from_plans;
pub(crate) use registry::build_dns_registry_for_workers;
#[cfg(test)]
use registry::group_uses_system;

#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) use bootstrap::wireguard_endpoint_resolver;
type Bootstraps = FxHashMap<Option<String>, Arc<dyn Resolver>>;

fn active_ranges(groups: &[ExpandedDnsGroup]) -> std::io::Result<Vec<IpNetwork>> {
    groups
        .iter()
        .filter_map(|group| group.fake_ip.as_ref())
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse().map_err(std::io::Error::other))
        .collect::<std::io::Result<_>>()
}
pub(crate) async fn check_interception(
    configs: &[crate::config::ResolvedConfig],
    groups: &[ExpandedDnsGroup],
    egress: &EgressSockets,
) -> std::io::Result<()> {
    let mut forbidden = active_ranges(groups)?;
    forbidden.extend(
        crate::config::tun_endpoint_ips(configs).map(|ip| IpNetwork::from(ip.to_canonical())),
    );
    let forbidden: Arc<[IpNetwork]> = forbidden.into();
    for config in configs {
        let crate::config::ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if tun.dns_hijack != Some(true) {
            continue;
        }
        if uses_system(tun.dns.as_ref(), groups) {
            SystemResolver::check_configuration(forbidden.clone(), egress).await?;
        }
    }
    Ok(())
}
pub(super) fn uses_system(dns: Option<&ResolvedDnsConfig>, groups: &[ExpandedDnsGroup]) -> bool {
    use crate::config::dns::DnsRole::{Direct, Proxy, Routing};
    let common = dns
        .and_then(ResolvedDnsConfig::resolved_group)
        .and_then(|name| groups.iter().find(|group| group.name == name));
    [Direct, Proxy, Routing].iter().any(|role| {
        let selected = groups
            .iter()
            .find(|group| group.policy.roles.contains(role));
        selected.or(common).is_none_or(|group| {
            group.use_default_resolver || group.specs.iter().any(|spec| spec.url == "system")
        })
    })
}
#[derive(Clone)]
struct PoolState {
    options: FakeIpOptions,
    pool: Arc<FakeIpPool>,
}

impl PoolState {
    fn compatible(&self, options: &FakeIpOptions) -> std::io::Result<bool> {
        let parse_network = |range: &Option<String>| {
            range
                .as_deref()
                .map(str::parse::<IpNetwork>)
                .transpose()
                .map_err(std::io::Error::other)
        };
        if parse_network(&self.options.ipv4_range)? != parse_network(&options.ipv4_range)?
            || parse_network(&self.options.ipv6_range)? != parse_network(&options.ipv6_range)?
            || self.options.max_entries != options.max_entries
        {
            return Ok(false);
        }
        self.pool.state_file_matches(options.state_file.as_deref())
    }
}

/// Registry of resolved DNS groups with lazy default resolver.
pub struct DnsRegistry {
    runtime: Arc<RuntimeDns>,
    workers: WorkerCount,
    limits: GlobalLimits,
    groups: FxHashMap<String, Arc<dyn Resolver>>,
    roles: super::routes::Roles,
    probe_group: Option<String>,
    bindings: FxHashMap<Option<String>, Arc<dyn Resolver>>,
    system_groups: std::collections::HashMap<String, bool>,
    /// Default resolver, created lazily only if needed.
    default_resolver: Option<Arc<dyn Resolver>>,
    forbidden: Arc<[IpNetwork]>,
    synthetic: Arc<[IpNetwork]>,
    pools: FxHashMap<String, PoolState>,
}

impl DnsRegistry {
    pub(crate) async fn prepare_validated(
        config: &mut crate::config::ValidatedConfigs,
        previous: Option<&Self>,
        tun: TunProtection<'_>,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        build_dns_registry_for_workers(
            std::mem::take(&mut config.dns_groups),
            config.global_limits,
            previous,
            tun,
            factory,
        )
        .await
    }

    #[cfg(unix)]
    pub(crate) fn runtime_clock(&self) -> &Arc<crate::clock::RuntimeClock> {
        &self.runtime.clock
    }

    #[cfg(unix)]
    pub(crate) fn client_transports(&self) -> ClientTransportFactory<'_> {
        self.runtime.factory(self.workers)
    }

    /// Creates a new empty registry.
    pub fn new(resources: &Arc<crate::resources::ResourceScope>) -> Self {
        Self::with_runtime(RuntimeDns::standalone(resources))
    }

    fn with_runtime(runtime: Arc<RuntimeDns>) -> Self {
        Self {
            limits: runtime.resources.limits(),
            runtime,
            workers: WorkerCount::STANDALONE,
            groups: FxHashMap::default(),
            roles: Default::default(),
            probe_group: None,
            bindings: Default::default(),
            system_groups: Default::default(),
            default_resolver: None,
            forbidden: Arc::from([]),
            synthetic: Arc::from([]),
            pools: FxHashMap::default(),
        }
    }

    /// Register a DNS group.
    pub fn register(&mut self, name: String, resolver: Arc<dyn Resolver>) {
        self.bindings.clear();
        self.groups.insert(name, resolver);
    }

    /// Get a resolver by group name, returns None if not found.
    pub fn get_by_name(&self, name: &str) -> Option<Arc<dyn Resolver>> {
        self.groups.get(name).cloned()
    }

    pub(crate) fn forbidden_ranges(&self) -> &[IpNetwork] {
        &self.forbidden
    }

    pub(crate) fn synthetic_ranges(&self) -> &[IpNetwork] {
        &self.synthetic
    }

    /// Candidate workers can receive DNS requests before activation commits.
    pub(crate) fn stage_new_fake_pools(&self, previous: &Self) {
        for (name, state) in &self.pools {
            if !previous
                .pools
                .get(name)
                .is_some_and(|old| Arc::ptr_eq(&old.pool, &state.pool))
            {
                state.pool.set_staged(true);
            }
        }
    }

    pub(crate) fn publish_fake_pools(&self) {
        for state in self.pools.values() {
            state.pool.set_staged(false);
        }
    }

    /// Gets or creates the guarded underlying system resolver with cached native lookups.
    /// Used when the effective DNS binding has no group after inheritance.
    pub fn get_or_create_default(&mut self) -> Arc<dyn Resolver> {
        let runtime = self.runtime.clone();
        let forbidden = self.forbidden.clone();
        self.default_resolver
            .get_or_insert_with(|| {
                let revision = runtime.resources.network_revision().clone();
                super::revision::native(&revision, move || default_native(&runtime, &forbidden))
            })
            .clone()
    }

    /// Gets the resolver for a compiled listener binding, or the underlying system resolver.
    pub fn get_for_server(&mut self, dns: Option<&ResolvedDnsConfig>) -> Arc<dyn Resolver> {
        let name = dns
            .and_then(ResolvedDnsConfig::resolved_group)
            .map(str::to_owned);
        self.binding(name)
    }

    /// Background probes have no listener and must inherit the configured DNS default.
    pub(crate) fn get_for_probes(&mut self) -> Arc<dyn Resolver> {
        self.binding(self.probe_group.clone())
    }

    fn binding(&mut self, name: Option<String>) -> Arc<dyn Resolver> {
        if let Some(binding) = self.bindings.get(&name) {
            return binding.clone();
        }
        let resolver = self.bind_for_server(name.as_deref());
        self.bindings.insert(name, resolver.clone());
        resolver
    }

    fn bind_for_server(&mut self, name: Option<&str>) -> Arc<dyn Resolver> {
        let resolver = match name {
            Some(group_name) => self
                .groups
                .get(group_name)
                .cloned()
                .expect("dns group should exist (validated)"),
            None => self.get_or_create_default(),
        };
        let native = real_only(self.runtime.clone(), self.forbidden.clone());
        self.roles.bind(resolver, native)
    }

    fn pool_handles(&self) -> Vec<Arc<FakeIpPool>> {
        self.pools
            .values()
            .map(|state| state.pool.clone())
            .collect()
    }

    pub async fn checkpoint(&self) -> std::io::Result<()> {
        let pools = self.pool_handles();
        tokio::task::spawn_blocking(move || checkpoint_pools(pools))
            .await
            .map_err(std::io::Error::other)?
    }

    pub async fn shutdown_checkpoint(&self) -> std::io::Result<()> {
        let pools = self.pool_handles();
        tokio::task::spawn_blocking(move || {
            let mut error = None;
            for pool in pools {
                if let Err(failure) = pool.shutdown_checkpoint() {
                    error = Some(failure);
                }
            }
            error.map_or(Ok(()), Err)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub fn snapshot_task(&self) -> DnsSnapshotTask {
        let pools: Vec<_> = self
            .pool_handles()
            .into_iter()
            .filter(|pool| pool.persistent())
            .collect();
        if pools.is_empty() {
            return DnsSnapshotTask(None);
        }
        DnsSnapshotTask(Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let pools = pools.clone();
                let result = tokio::task::spawn_blocking(move || checkpoint_pools(pools)).await;
                match result {
                    Ok(Ok(())) => (),
                    failure => log::warn!("Fake DNS snapshot failed: {failure:?}"),
                }
            }
        })))
    }
}

fn default_native(runtime: &Arc<RuntimeDns>, forbidden: &Arc<[IpNetwork]>) -> Arc<dyn Resolver> {
    let cache = CachingNativeResolver::DEFAULT_RESULT_TIMEOUT_SECS;
    let native = Arc::new(CachingNativeResolver::with_lookup(runtime.clone(), cache));
    let native = SystemResolver::new(native, forbidden.clone(), Duration::from_secs(5), runtime);
    real_only(Arc::new(native), forbidden.clone())
}

fn checkpoint_pools(pools: Vec<Arc<FakeIpPool>>) -> std::io::Result<()> {
    let mut error = None;
    for pool in pools {
        if let Err(failure) = pool.checkpoint() {
            log::warn!("Fake DNS pool checkpoint failed: {failure}");
            error = Some(failure);
        }
    }
    error.map_or(Ok(()), Err)
}

pub struct DnsSnapshotTask(Option<tokio::task::JoinHandle<()>>);

impl Drop for DnsSnapshotTask {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

/// Build DnsRegistry from expanded DNS groups.
///
/// Groups must be in topological order (bootstrap dependencies first).
/// This function:
/// - Builds client chain groups from expanded client chains
/// - Defers upstream hostname lookup until the selected candidate is used
/// - Creates HickoryResolver instances
#[allow(dead_code)] // Public library entry point; the binary prepares with explicit limits.
pub async fn build_dns_registry(
    groups: Vec<ExpandedDnsGroup>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_with_limits(groups, resources.limits(), resources).await
}

pub async fn build_dns_registry_with_limits(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_reusing(groups, limits, None, resources).await
}

pub async fn build_dns_registry_reusing(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_for_runtime(
        groups,
        limits,
        previous,
        TunProtection::default(),
        resources,
    )
    .await
}

pub async fn build_dns_registry_for_runtime(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
    tun: TunProtection<'_>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<DnsRegistry> {
    let clock = previous.map_or_else(Arc::default, |registry| registry.runtime.clock.clone());
    let egress = previous.map_or_else(EgressSockets::default, |registry| {
        registry.runtime.egress.clone()
    });
    let factory = ClientTransportFactory::new(resources, WorkerCount::STANDALONE, &clock, &egress);
    build_dns_registry_for_workers(groups, limits, previous, tun, &factory).await
}

#[derive(Clone, Copy, Default)]
pub struct TunProtection<'a> {
    pub endpoints: &'a [std::net::IpAddr],
    pub protect_endpoints: bool,
}
#[cfg(test)]
mod scope_tests;
#[cfg(test)]
mod tests;
