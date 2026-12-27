use super::*;
use crate::client_proxy_chain::ClientChainGroup;
use crate::dns::hickory_resolver::Route;
use plans::{
    HickoryResolverPlan, build_hickory_from_server, build_hickory_resolver_group,
    server_to_ns_config,
};
/// Wrap a resolver with optional timeout and return as Arc<dyn Resolver>.
/// Wraps in TimeoutResolver before Arc to avoid double indirection.
fn wrap_resolver<T: Resolver + 'static>(resolver: T, timeout_secs: u32) -> Arc<dyn Resolver> {
    if timeout_secs > 0 {
        Arc::new(TimeoutResolver::with_timeout(
            resolver,
            Duration::from_secs(timeout_secs as u64),
        ))
    } else {
        Arc::new(resolver)
    }
}
/// Build a resolver from parsed DNS server entries.
/// When all entries are hickory-backed with compatible settings, pools them
/// into a single hickory resolver instead of using CompositeResolver.
#[cfg(test)]
pub fn build_resolver(
    entries: Vec<ParsedDnsServerEntry>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Arc<dyn Resolver>> {
    build_resolver_with_limits(
        entries,
        resources.limits(),
        Arc::from([]),
        &RuntimeDns::standalone(resources),
    )
}

pub(super) fn build_resolver_with_limits(
    entries: Vec<ParsedDnsServerEntry>,
    limits: GlobalLimits,
    forbidden: Arc<[IpNetwork]>,
    runtime: &Arc<RuntimeDns>,
) -> std::io::Result<Arc<dyn Resolver>> {
    if entries.is_empty() {
        return Err(std::io::Error::other("no DNS servers configured"));
    }

    // Try to pool all hickory-backed entries into one resolver.
    if let Some(pooled) = try_build_hickory_pool(&entries, limits, runtime)? {
        return Ok(pooled);
    }

    // Fallback: build individual resolvers and composite them.
    let mut resolvers: Vec<Arc<dyn Resolver>> = Vec::with_capacity(entries.len());

    for entry in entries {
        resolvers.push(build_one(entry, limits, &forbidden, runtime)?);
    }
    if resolvers.len() == 1 {
        Ok(resolvers.pop().unwrap())
    } else {
        Ok(Arc::new(CompositeResolver::new(resolvers)))
    }
}
fn options(entry: &ParsedDnsServerEntry, limits: GlobalLimits) -> HickoryResolverOptions {
    let timeout_secs = entry.timeout_secs;
    HickoryResolverOptions {
        ip_strategy: entry.ip_strategy,
        request_timeout: (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64)),
        connect_timeout: Duration::from_secs(entry.connect_timeout_secs as u64),
        attempts: entry.attempts,
        quic_memory_bytes: limits.quic_dns_memory_bytes,
        quic_socket_buffer: limits.quic_socket_buffer,
    }
}
fn build_one(
    entry: ParsedDnsServerEntry,
    limits: GlobalLimits,
    forbidden: &Arc<[IpNetwork]>,
    runtime: &Arc<RuntimeDns>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let options = options(&entry, limits);
    match entry.server {
        ParsedDnsServer::System => Ok(system(
            entry.native_cache_secs,
            entry.timeout_secs,
            options,
            forbidden,
            runtime,
        )),
        server => build_hickory_from_server(
            server,
            entry.client_chain,
            entry.bootstrap_resolver,
            options,
            runtime,
        ),
    }
}
fn system(
    cache: u32,
    timeout_secs: u32,
    options: HickoryResolverOptions,
    forbidden: &Arc<[IpNetwork]>,
    runtime: &Arc<RuntimeDns>,
) -> Arc<dyn Resolver> {
    let native: Arc<dyn Resolver> = if cache == 0 {
        runtime.clone()
    } else {
        Arc::new(CachingNativeResolver::with_lookup(
            runtime.clone(),
            cache.into(),
        ))
    };
    wrap_resolver(
        SystemResolver::new(
            native,
            forbidden.clone(),
            options.request_timeout.unwrap_or(Duration::from_secs(5)),
            runtime,
        ),
        timeout_secs,
    )
}
/// Attempt to build a single pooled hickory resolver from all entries.
/// Returns None if entries contain system resolvers, or if entries have
/// heterogeneous settings (different chains, bootstraps, timeouts, etc.).
/// Pooling is only safe when all entries share the same runtime config,
/// since a single hickory resolver applies one set of options to all its
/// nameservers.
fn try_build_hickory_pool(
    entries: &[ParsedDnsServerEntry],
    limits: GlobalLimits,
    runtime: &RuntimeDns,
) -> std::io::Result<Option<Arc<dyn Resolver>>> {
    let Some(first) = compatible_entries(entries) else {
        return Ok(None);
    };
    let Some(ns_pairs) = entries
        .iter()
        .map(|e| server_to_ns_config(&e.server))
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    let route = Route::new(first.client_chain.clone(), first.bootstrap_resolver.clone());
    let options = options(first, limits);
    let descriptions: Vec<String> = entries.iter().map(|e| format!("{:?}", e.server)).collect();
    let description = format!("pool[{}]", descriptions.join(", "));

    let resolver =
        HickoryResolver::build_pooled_at(ns_pairs, route, options, description, runtime)?;

    Ok(Some(Arc::new(resolver)))
}
fn compatible_entries(entries: &[ParsedDnsServerEntry]) -> Option<&ParsedDnsServerEntry> {
    let first = entries.first()?;
    (entries.len() > 1 && entries.iter().all(|e| compatible(first, e))).then_some(first)
}
fn compatible(first: &ParsedDnsServerEntry, entry: &ParsedDnsServerEntry) -> bool {
    Arc::ptr_eq(&entry.client_chain, &first.client_chain)
        && Arc::ptr_eq(&entry.bootstrap_resolver, &first.bootstrap_resolver)
        && entry.timeout_secs == first.timeout_secs
        && entry.connect_timeout_secs == first.connect_timeout_secs
        && entry.attempts == first.attempts
        && entry.ip_strategy == first.ip_strategy
}
/// Build a resolver from expanded DNS specs, wrapping hickory-backed groups
/// in RefreshingResolver for stale connection mitigation.
pub(super) async fn build_resolver_from_specs(
    specs: &[ExpandedDnsSpec],
    registry: &DnsRegistry,
    group_name: &str,
    bootstraps: &mut Bootstraps,
) -> std::io::Result<Arc<dyn Resolver>> {
    if specs.is_empty() {
        return Err(std::io::Error::other("no DNS servers configured"));
    }
    let (entries, plans) = collect(specs, registry, bootstraps).await?;
    if !plans.is_empty()
        && entries
            .iter()
            .all(|e| !matches!(e.server, ParsedDnsServer::System))
    {
        return refreshing(plans, group_name).await;
    }
    build_resolver_with_limits(
        entries,
        registry.limits,
        registry.forbidden.clone(),
        &registry.runtime,
    )
}
type Entries = (Vec<ParsedDnsServerEntry>, Vec<HickoryResolverPlan>);
async fn collect(
    specs: &[ExpandedDnsSpec],
    registry: &DnsRegistry,
    bootstraps: &mut Bootstraps,
) -> std::io::Result<Entries> {
    let mut entries: Vec<ParsedDnsServerEntry> = Vec::with_capacity(specs.len());
    let mut plans: Vec<HickoryResolverPlan> = Vec::new();
    for spec in specs {
        let (entry, plan) = build_entry_and_plan(spec, registry, bootstraps).await?;
        if let Some(p) = plan {
            plans.push(p);
        }
        entries.push(entry);
    }
    Ok((entries, plans))
}
async fn refreshing(
    plans: Vec<HickoryResolverPlan>,
    group_name: &str,
) -> std::io::Result<Arc<dyn Resolver>> {
    let description = group_name.to_string();
    let factory: ResolverFactory = Arc::new(move || {
        let plans = plans.clone();
        Box::pin(async move { build_hickory_resolver_group(&plans).await })
    });

    let policy = RefreshPolicy {
        max_idle: Duration::from_secs(60),
        retry_once_after_refresh: true,
    };

    let refreshing = RefreshingResolver::new(factory, policy, description).await?;
    Ok(Arc::new(refreshing))
}
/// Build a ParsedDnsServerEntry and optionally a HickoryResolverPlan from an expanded spec.
/// The plan is returned for non-system resolvers so they can be rebuilt on refresh.
pub(super) async fn build_entry_and_plan(
    spec: &ExpandedDnsSpec,
    registry: &DnsRegistry,
    bootstraps: &mut Bootstraps,
) -> std::io::Result<(ParsedDnsServerEntry, Option<HickoryResolverPlan>)> {
    // Parse URL
    let parsed_url = ParsedDnsUrl::parse_with_server_name(&spec.url, spec.server_name.as_deref())
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let bootstrap_resolver = bootstrap(spec, registry, bootstraps)?;
    let chain_group = chain(spec, registry, &bootstrap_resolver)?;
    let plan = plan(
        spec,
        registry,
        &parsed_url,
        &chain_group,
        &bootstrap_resolver,
    )?;
    let server = server(parsed_url, &bootstrap_resolver).await?;
    let entry = entry(spec, server, chain_group, bootstrap_resolver);
    Ok((entry, plan))
}
fn entry(
    spec: &ExpandedDnsSpec,
    server: ParsedDnsServer,
    chain_group: Arc<ClientChainGroup>,
    bootstrap_resolver: Arc<dyn Resolver>,
) -> ParsedDnsServerEntry {
    ParsedDnsServerEntry {
        server,
        client_chain: chain_group,
        bootstrap_resolver,
        ip_strategy: spec.ip_strategy,
        timeout_secs: spec.timeout_secs,
        connect_timeout_secs: spec.connect_timeout_secs,
        attempts: spec.attempts,
        native_cache_secs: spec.native_cache_secs,
    }
}
async fn server(
    parsed_url: ParsedDnsUrl,
    bootstrap_resolver: &Arc<dyn Resolver>,
) -> std::io::Result<ParsedDnsServer> {
    let resolved_ip = match parsed_url.hostname() {
        Some(name) => Some(plans::resolve(bootstrap_resolver, name).await?[0].ip()),
        None => None,
    };
    parsed_url
        .to_parsed_server(resolved_ip)
        .map_err(|e| std::io::Error::other(e.to_string()))
}
// Reuses bootstrap transports across DNS servers with the same policy.
fn bootstrap(
    spec: &ExpandedDnsSpec,
    registry: &DnsRegistry,
    bootstraps: &mut Bootstraps,
) -> std::io::Result<Arc<dyn Resolver>> {
    if let Some(resolver) = spec
        .bootstrap_url
        .as_deref()
        .and_then(|name| registry.get_by_name(name))
    {
        return Ok(resolver);
    } else if let Some(resolver) = bootstraps.get(&spec.bootstrap_url) {
        return Ok(resolver.clone());
    }
    let resolver = match &spec.bootstrap_url {
        Some(url) => native(url, registry)?,
        None => real_only(registry.runtime.clone(), registry.forbidden.clone()),
    };
    bootstraps.insert(spec.bootstrap_url.clone(), resolver.clone());
    Ok(resolver)
}
fn native(bootstrap_url: &str, registry: &DnsRegistry) -> std::io::Result<Arc<dyn Resolver>> {
    // Parse as URL and build a simple resolver
    let bootstrap_parsed = ParsedDnsUrl::parse(bootstrap_url).map_err(|e| {
        std::io::Error::other(format!("invalid bootstrap_url '{}': {}", bootstrap_url, e))
    })?;

    let bootstrap_server = bootstrap_parsed
        .to_parsed_server(None)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    build_native_bootstrap(
        bootstrap_server,
        registry.limits,
        &registry.forbidden,
        &registry.runtime,
    )
}
fn chain(
    spec: &ExpandedDnsSpec,
    registry: &DnsRegistry,
    bootstrap_resolver: &Arc<dyn Resolver>,
) -> std::io::Result<Arc<ClientChainGroup>> {
    let factory = registry.runtime.factory(registry.workers);
    let chain_group = if spec.client_chains.is_empty() {
        Arc::new(factory.build_direct_group(bootstrap_resolver.clone()))
    } else {
        let chains = if spec.client_chains.len() == 1 {
            NoneOrSome::One(spec.client_chains[0].clone())
        } else {
            NoneOrSome::Some(spec.client_chains.clone())
        };
        Arc::new(factory.build_group(chains, bootstrap_resolver.clone(), registry.limits)?)
    };
    Ok(chain_group)
}
fn tuning(spec: &ExpandedDnsSpec, registry: &DnsRegistry) -> HickoryResolverOptions {
    let timeout_secs = spec.timeout_secs;
    HickoryResolverOptions {
        ip_strategy: spec.ip_strategy,
        request_timeout: (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64)),
        connect_timeout: Duration::from_secs(spec.connect_timeout_secs as u64),
        attempts: spec.attempts,
        quic_memory_bytes: registry.limits.quic_dns_memory_bytes,
        quic_socket_buffer: registry.limits.quic_socket_buffer,
    }
}
fn plan(
    spec: &ExpandedDnsSpec,
    registry: &DnsRegistry,
    parsed_url: &ParsedDnsUrl,
    chain_group: &Arc<ClientChainGroup>,
    bootstrap_resolver: &Arc<dyn Resolver>,
) -> std::io::Result<Option<HickoryResolverPlan>> {
    if matches!(parsed_url, ParsedDnsUrl::System) {
        return Ok(None);
    }
    let options = tuning(spec, registry);
    Ok(Some(HickoryResolverPlan {
        runtime: registry.runtime.clone(),
        parsed_url: parsed_url.clone(),
        chain_group: chain_group.clone(),
        bootstrap_resolver: bootstrap_resolver.clone(),
        chain_key: key(spec)?,
        bootstrap_key: spec.bootstrap_url.clone(),
        options,
        description: spec.url.clone(),
    }))
}
fn key(spec: &ExpandedDnsSpec) -> std::io::Result<String> {
    serde_json::to_string(&(
        &spec.client_chains,
        crate::control::catalog::chain_selection_key(&spec.client_chains),
    ))
    .map_err(|e| std::io::Error::other(format!("failed to serialize client_chains: {e}")))
}
