use super::*;
pub(super) fn group_uses_system(
    group: &mut ExpandedDnsGroup,
    system_groups: &std::collections::HashMap<String, bool>,
) -> std::io::Result<bool> {
    if group.use_default_resolver {
        return Ok(true);
    }
    for spec in &mut group.specs {
        if spec.url == "system" {
            return Ok(true);
        }
        if spec_uses_system(spec, system_groups)? {
            return Ok(true);
        }
    }
    Ok(false)
}
fn spec_uses_system(
    spec: &mut ExpandedDnsSpec,
    system_groups: &std::collections::HashMap<String, bool>,
) -> std::io::Result<bool> {
    let proxy_hostname = has_proxy_hostname(spec)?;
    Ok(
        (proxy_hostname || ParsedDnsUrl::parse(&spec.url).is_ok_and(|url| url.has_hostname()))
            && spec.bootstrap_url.as_ref().is_none_or(|bootstrap| {
                system_groups
                    .get(bootstrap)
                    .copied()
                    .unwrap_or(bootstrap == "system")
            }),
    )
}
fn has_proxy_hostname(spec: &mut ExpandedDnsSpec) -> std::io::Result<bool> {
    let mut proxy_hostname = false;
    for chain in &mut spec.client_chains {
        for hop in chain.hops.iter_mut() {
            crate::config::resolved_visit::visit_hop(hop, &mut |client| {
                proxy_hostname |= client.address.address().hostname().is_some();
                Ok(())
            })?;
        }
    }
    Ok(proxy_hostname)
}
struct RegistryRanges {
    synthetic: Vec<IpNetwork>,
    forbidden: Vec<IpNetwork>,
}

fn registry_forbidden_ranges(
    groups: &[ExpandedDnsGroup],
    previous: Option<&DnsRegistry>,
    synthetic_endpoints: &[std::net::IpAddr],
    protect_tun_endpoints: bool,
) -> std::io::Result<RegistryRanges> {
    let mut synthetic = active_ranges(groups)?;
    if let Some(previous) = previous {
        extend(&mut synthetic, previous.synthetic_ranges().iter().copied());
    }
    crate::config::validate_tun_endpoints(synthetic_endpoints.iter().copied(), &synthetic)?;

    let mut forbidden = synthetic.clone();
    if let Some(previous) = previous {
        extend(&mut forbidden, previous.forbidden_ranges().iter().copied());
    }
    if !forbidden.is_empty() || protect_tun_endpoints {
        let endpoints = synthetic_endpoints
            .iter()
            .map(|ip| IpNetwork::from(ip.to_canonical()));
        extend(&mut forbidden, endpoints);
    }
    Ok(RegistryRanges {
        synthetic,
        forbidden,
    })
}

fn extend(ranges: &mut Vec<IpNetwork>, input: impl Iterator<Item = IpNetwork>) {
    for range in input {
        if !ranges.contains(&range) {
            ranges.push(range);
        }
    }
}
pub(crate) async fn build_dns_registry_for_workers(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
    tun: TunProtection<'_>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<DnsRegistry> {
    let runtime = reusable_dns_runtime(previous, factory)?;
    let ranges =
        registry_forbidden_ranges(&groups, previous, tun.endpoints, tun.protect_endpoints)?;
    let mut registry = DnsRegistry {
        limits,
        workers: factory.workers(),
        forbidden: ranges.forbidden.into(),
        synthetic: ranges.synthetic.into(),
        pools: previous
            .map(|registry| registry.pools.clone())
            .unwrap_or_default(),
        ..DnsRegistry::with_runtime(runtime)
    };

    registry.register_groups(groups, previous).await?;
    Ok(registry)
}
impl DnsRegistry {
    async fn register_groups(
        &mut self,
        mut groups: Vec<ExpandedDnsGroup>,
        previous: Option<&Self>,
    ) -> std::io::Result<()> {
        groups.sort_by_key(|g| {
            !g.policy
                .roles
                .contains(&crate::config::dns::DnsRole::ProxyBootstrap)
        });
        let mut bootstraps = FxHashMap::default();
        for group in groups {
            self.add_group(group, previous, &mut bootstraps).await?;
        }
        Ok(())
    }
    async fn add_group(
        &mut self,
        mut group: ExpandedDnsGroup,
        previous: Option<&Self>,
        bootstraps: &mut Bootstraps,
    ) -> std::io::Result<()> {
        self.validate_group(&mut group)?;
        let resolver = self.resolver_for(&group, bootstraps).await?;
        let hosts = Arc::new(group.hosts);
        let local = HostsResolver::wrap(hosts.clone(), resolver);
        let real = real_only(local, self.forbidden.clone());
        let old = previous.and_then(|previous| previous.pools.get(&group.name));
        let resolver = match group.fake_ip {
            Some(options) => {
                let pool = self.allocate(&group.name, old, options.clone()).await?;
                fake_resolver(options, real, pool, hosts)?
            }
            None => disabled(old, real, &group.name),
        };
        self.register_policy(group.name, group.policy, resolver);
        Ok(())
    }

    fn register_policy(
        &mut self,
        name: String,
        policy: crate::config::dns::GroupPolicy,
        resolver: Arc<dyn Resolver>,
    ) {
        if policy.probe_default {
            self.probe_group = Some(name.clone());
        }
        for role in policy.roles {
            self.roles.set(role, resolver.clone());
        }
        self.register(name, resolver);
    }
    fn validate_group(&mut self, group: &mut ExpandedDnsGroup) -> std::io::Result<()> {
        self.validate_hosts(group)?;
        let system = group_uses_system(group, &self.system_groups)?;
        self.system_groups.insert(group.name.clone(), system);
        check_group_endpoints(&group.specs, &self.forbidden)?;
        Ok(())
    }
    fn validate_hosts(&self, group: &ExpandedDnsGroup) -> std::io::Result<()> {
        if group.hosts.addresses().any(|ip| {
            self.forbidden
                .iter()
                .any(|range| range.contains(ip.to_canonical()))
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "DNS group '{}' hosts address overlaps a synthetic endpoint",
                    group.name
                ),
            ));
        }
        Ok(())
    }
    async fn resolver_for(
        &mut self,
        group: &ExpandedDnsGroup,
        bootstraps: &mut Bootstraps,
    ) -> std::io::Result<Arc<dyn Resolver>> {
        if group.fake_ip.is_some() && group.specs.iter().any(|spec| spec.url == "system") {
            SystemResolver::check_configuration(self.forbidden.clone(), &self.runtime.egress)
                .await?;
        }
        if group.use_default_resolver {
            return Ok(self.get_or_create_default());
        }
        self.build_candidates(group, bootstraps).await
    }

    // WireGuard carriers are constructed before the main registry. Only the validated
    // literal, direct bootstrap group is safe to prepare at this stage.
    #[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
    pub(super) async fn carrier_bootstrap(
        &self,
        groups: &[ExpandedDnsGroup],
    ) -> std::io::Result<Option<Arc<dyn Resolver>>> {
        let role = crate::config::dns::DnsRole::ProxyBootstrap;
        let Some(group) = groups
            .iter()
            .find(|group| group.policy.roles.contains(&role))
        else {
            return Ok(None);
        };
        self.validate_hosts(group)?;
        check_group_endpoints(&group.specs, &self.forbidden)?;
        let resolver = self
            .build_candidates(group, &mut Bootstraps::default())
            .await?;
        let local = HostsResolver::wrap(Arc::new(group.hosts.clone()), resolver);
        Ok(Some(real_only(local, self.forbidden.clone())))
    }

    async fn build_candidates(
        &self,
        group: &ExpandedDnsGroup,
        bootstraps: &mut Bootstraps,
    ) -> std::io::Result<Arc<dyn Resolver>> {
        use crate::dns::policy::{Candidate, Pool};
        let mut candidates = Vec::with_capacity(group.specs.len());
        for spec in &group.specs {
            let resolver = entries::build_candidate(spec, self, &group.name, bootstraps).await?;
            candidates.push(Candidate::new(resolver, &spec.policy, spec.ip_strategy)?);
        }
        Pool::build(candidates, group.policy.clone())
    }
    async fn allocate(
        &mut self,
        name: &str,
        old: Option<&PoolState>,
        options: FakeIpOptions,
    ) -> std::io::Result<Arc<FakeIpPool>> {
        options.validate()?;
        let pool = match old {
            Some(old) => reuse(old, &options, name)?,
            None => create(options.clone(), name.to_owned()).await?,
        };
        self.pools.insert(
            name.to_owned(),
            PoolState {
                options,
                pool: pool.clone(),
            },
        );
        Ok(pool)
    }
}
fn disabled(old: Option<&PoolState>, real: Arc<dyn Resolver>, name: &str) -> Arc<dyn Resolver> {
    if old.is_some() {
        log::warn!(
            "Fake DNS disabled for '{}'; cached fake addresses may fail",
            name
        );
    }
    real
}
fn fake_resolver(
    options: FakeIpOptions,
    real: Arc<dyn Resolver>,
    pool: Arc<FakeIpPool>,
    hosts: Arc<crate::dns::StaticHosts>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let context = DnsContext::with_pool(options, real.clone(), pool)?.with_hosts(hosts);
    Ok(Arc::new(FakeDnsResolver::new(real, Arc::new(context))))
}

fn reuse(old: &PoolState, options: &FakeIpOptions, name: &str) -> std::io::Result<Arc<FakeIpPool>> {
    if !old.compatible(options)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "DNS group '{}' changes fake IP pool ownership/range/capacity; explicit restart required",
                name
            ),
        ));
    }
    Ok(old.pool.clone())
}
async fn create(options: FakeIpOptions, owner: String) -> std::io::Result<Arc<FakeIpPool>> {
    Ok(Arc::new(
        tokio::task::spawn_blocking(move || FakeIpPool::new_scoped(&options, &owner))
            .await
            .map_err(std::io::Error::other)??,
    ))
}
fn reusable_dns_runtime(
    previous: Option<&DnsRegistry>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Arc<RuntimeDns>> {
    let Some(previous) = previous else {
        return Ok(RuntimeDns::new(factory));
    };
    let runtime = &previous.runtime;
    if !Arc::ptr_eq(&runtime.resources, factory.resources()) {
        return Err(crate::rules::invalid(
            "DNS registry belongs to a different runtime resource scope",
        ));
    }
    if !Arc::ptr_eq(&runtime.clock, factory.clock()) {
        return Err(crate::rules::invalid(
            "DNS registry belongs to a different runtime clock",
        ));
    }
    if !runtime.same_egress(factory.egress()) {
        return Err(crate::rules::invalid(
            "DNS registry belongs to a different socket egress owner",
        ));
    }
    Ok(runtime.clone())
}

fn check_group_endpoints(
    specs: &[ExpandedDnsSpec],
    forbidden: &[IpNetwork],
) -> std::io::Result<()> {
    for spec in specs {
        for endpoint in std::iter::once(spec.url.as_str()).chain(spec.bootstrap_url.as_deref()) {
            let ip = endpoint_ip(endpoint);
            if ip.is_some_and(|ip| {
                forbidden
                    .iter()
                    .any(|range| range.contains(ip.to_canonical()))
            }) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "DNS/bootstrap endpoint overlaps a synthetic endpoint",
                ));
            }
        }
    }
    Ok(())
}
fn endpoint_ip(endpoint: &str) -> Option<std::net::IpAddr> {
    let url = url::Url::parse(endpoint).ok()?;
    match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
        Some(url::Host::Domain(host)) => host.parse().ok(),
        None => None,
    }
}
