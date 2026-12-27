use super::*;
use std::io;
mod roles;

type RawGroups = HashMap<String, DnsConfigGroup>;
type Composed = HashMap<String, ComposedDnsGroup>;
type Policies = HashMap<String, Option<crate::dns::fake_ip::FakeIpOptions>>;

pub(super) fn resolve_dns(
    inputs: &mut inputs::Inputs,
    mut default: Option<DnsConfig>,
    clients: &compiler::Groups,
    limits: GlobalLimits,
) -> io::Result<Vec<ExpandedDnsGroup>> {
    let inherited = extract_inbound_dns(
        &mut inputs.servers,
        &mut inputs.tunnels,
        &mut default,
        &mut inputs.dns,
    )?;
    let policies = fake_policies(&inputs.dns)?;
    let groups = expand_dns_groups_composition(std::mem::take(&mut inputs.dns))?;
    let bindings = Bindings {
        clients,
        pems: &inputs.pems,
        rules: &inputs.rules,
        limits,
    };
    materialize(&groups, &bindings, policies, &inherited, &default)
}

fn materialize(
    groups: &Composed,
    bindings: &Bindings<'_>,
    mut policies: Policies,
    inherited: &HashSet<String>,
    default: &Option<DnsConfig>,
) -> io::Result<Vec<ExpandedDnsGroup>> {
    let order = topological_sort_dns_groups_by_bootstrap(groups)?;
    let names = groups.keys().map(String::as_str).collect();
    validate_dns_group_ref(default, &names, "global_settings.default_dns")?;
    let mut budget = MAX_DNS_CLIENT_NODES;
    let mut result = Vec::new();
    for name in order {
        let group = &groups[&name];
        let specs = expand_dns_specs(&group.specs, bindings, &names, &mut budget)?;
        roles::validate(&group.policy, &specs)?;
        result.push(ExpandedDnsGroup {
            policy: probe_policy(group, default.as_ref(), &name),
            hosts: group.hosts.clone(),
            fake_ip: policies.remove(&name).flatten(),
            use_default_resolver: inherited.contains(&name),
            name,
            specs,
        });
    }
    Ok(result)
}
fn probe_policy(
    group: &ComposedDnsGroup,
    default: Option<&DnsConfig>,
    name: &str,
) -> crate::config::dns::GroupPolicy {
    let mut policy = group.policy.clone();
    policy.probe_default = default.and_then(DnsConfig::resolved_group) == Some(name);
    policy
}

fn fake_policies(groups: &RawGroups) -> io::Result<Policies> {
    let mut result = HashMap::new();
    let mut files = HashSet::new();
    for (name, group) in groups {
        let policy = group.fake_ip.as_ref().and_then(|c| c.options());
        if let Some(options) = &policy {
            options.validate()?;
            if let Some(path) = &options.state_file
                && !files.insert(path.clone())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple fake DNS contexts own the same state_file",
                ));
            }
        }
        check_fake_references(group, groups)?;
        result.insert(name.clone(), policy);
    }
    Ok(result)
}

fn check_fake_references(group: &DnsConfigGroup, groups: &RawGroups) -> io::Result<()> {
    if group.fake_ip.is_some() {
        return Ok(());
    }
    let mut references = group.dns_servers.iter().filter_map(|s| s.as_group_ref());
    let fake = references.any(|name| {
        groups
            .get(name)
            .and_then(|g| g.fake_ip.as_ref())
            .and_then(|c| c.options())
            .is_some()
    });
    if !fake {
        return Ok(());
    }
    Err(fake_reference_error(group))
}

fn fake_reference_error(group: &DnsConfigGroup) -> io::Error {
    let message = if group.hosts.is_empty() {
        "DNS composition referencing a fake IP group requires an explicit fake_ip policy; reference the group directly to share its pool"
    } else {
        "DNS composition or inline hosts overlay referencing a fake IP group requires an explicit fake_ip policy for a separate context; to share its pool, put hosts on the referenced group and reference it without an overlay"
    };

    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Shared dependency ordering; DNS maps only the diagnostic vocabulary.
pub(super) fn topological_sort(
    dependencies: &HashMap<String, Vec<String>>,
) -> std::io::Result<Vec<String>> {
    use blazecore_domain::source_plan::{GroupKey, topological_order};
    let dependencies = dependencies
        .iter()
        .map(|(key, refs)| {
            (
                GroupKey(key.clone()),
                refs.iter().cloned().map(GroupKey).collect(),
            )
        })
        .collect();
    topological_order(&dependencies)
        .map(|order| order.into_iter().map(|key| key.0).collect())
        .map_err(compiler::plan_error)
}

pub(super) struct ComposedDnsGroup {
    pub(super) specs: Vec<DnsServerSpec>,
    policy: crate::config::dns::GroupPolicy,
    pub(super) hosts: crate::dns::StaticHosts,
    upstream_cost: DnsExpansionCost,
    host_cost: DnsExpansionCost,
}

#[derive(Clone, Copy, Default)]
pub(super) struct DnsExpansionCost {
    pub(super) entries: usize,
    pub(super) bytes: usize,
}

impl DnsExpansionCost {
    pub(super) const LIMIT: Self = Self {
        entries: 65_536,
        bytes: 64 * 1024 * 1024,
    };

    pub(super) fn upstream(spec: &DnsServerSpec) -> std::io::Result<Self> {
        // Meter nested client settings without allocating a serialized copy.
        let mut bytes = DnsEncodedBytes(std::mem::size_of_val(spec));
        serde_json::to_writer(&mut bytes, spec).map_err(|_| {
            crate::config::composition::invalid("could not measure DNS upstream settings")
        })?;
        Ok(Self {
            entries: 1,
            bytes: bytes.0,
        })
    }

    fn hosts(hosts: &crate::dns::StaticHosts) -> Self {
        let (entries, bytes) = hosts.expansion_cost();
        Self { entries, bytes }
    }

    fn sum(self, other: Self) -> Self {
        Self {
            entries: self.entries.saturating_add(other.entries),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }

    fn charge(&mut self, cost: Self) -> std::io::Result<()> {
        let entries = self.entries.checked_sub(cost.entries).ok_or_else(|| {
            crate::config::composition::invalid(
                "combined DNS group expansion exceeds 65536 entries",
            )
        })?;
        let bytes = self.bytes.checked_sub(cost.bytes).ok_or_else(|| {
            crate::config::composition::invalid("combined DNS group expansion exceeds 64 MiB")
        })?;
        *self = Self { entries, bytes };
        Ok(())
    }
}

struct DnsEncodedBytes(usize);

impl std::io::Write for DnsEncodedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Expands DNS group references and inherits static hosts in reference order.
pub(super) fn expand_dns_groups_composition(
    dns_groups: HashMap<String, DnsConfigGroup>,
) -> std::io::Result<HashMap<String, ComposedDnsGroup>> {
    expand_dns_groups_with_budget(dns_groups, DnsExpansionCost::LIMIT)
}

pub(super) fn expand_dns_groups_with_budget(
    mut dns_groups: HashMap<String, DnsConfigGroup>,
    mut budget: DnsExpansionCost,
) -> std::io::Result<HashMap<String, ComposedDnsGroup>> {
    let mut dependencies = HashMap::new();
    for (name, group) in &dns_groups {
        let deps = references(name, group, &dns_groups)?;
        dependencies.insert(name.clone(), deps);
    }
    let order = dns_order(&dependencies, "composition")?;
    let mut expanded = HashMap::new();
    for name in order {
        let group = dns_groups.remove(&name).expect("sorted DNS group exists");
        let group = compose_dns_group(group, &expanded, &mut budget)?;
        expanded.insert(name, group);
    }
    Ok(expanded)
}

fn references(owner: &str, group: &DnsConfigGroup, groups: &RawGroups) -> io::Result<Vec<String>> {
    let mut deps = Vec::new();
    for name in group.dns_servers.iter().filter_map(|s| s.as_group_ref()) {
        if !groups.contains_key(name) {
            let message = format!("DNS group '{owner}' references unknown group '{name}'");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        }
        deps.push(name.to_owned());
    }
    Ok(deps)
}

fn dns_order(dependencies: &HashMap<String, Vec<String>>, kind: &str) -> io::Result<Vec<String>> {
    topological_sort(dependencies).map_err(|error| {
        let message = error
            .to_string()
            .replace("client groups", &format!("DNS groups ({kind})"));
        io::Error::new(io::ErrorKind::InvalidInput, message)
    })
}

fn compose_dns_group(
    group: DnsConfigGroup,
    expanded: &Composed,
    budget: &mut DnsExpansionCost,
) -> io::Result<ComposedDnsGroup> {
    let host_cost = DnsExpansionCost::hosts(&group.hosts);
    budget.charge(host_cost.sum(DnsExpansionCost {
        entries: 1,
        bytes: group.dns_group.len(),
    }))?;
    let mut result = ComposedDnsGroup {
        policy: group.policy,
        hosts: group.hosts,
        host_cost,
        specs: Vec::new(),
        upstream_cost: Default::default(),
    };
    for spec in group.dns_servers.into_vec() {
        result.include(spec, expanded, budget)?;
    }
    result.host_cost = DnsExpansionCost::hosts(&result.hosts);
    Ok(result)
}

impl ComposedDnsGroup {
    fn include(
        &mut self,
        spec: DnsServerSpec,
        expanded: &Composed,
        budget: &mut DnsExpansionCost,
    ) -> io::Result<()> {
        if let Some(name) = spec.as_group_ref() {
            let referenced = &expanded[name];
            // Charge all candidates, including hosts shadowed by earlier entries.
            budget.charge(referenced.upstream_cost.sum(referenced.host_cost))?;
            self.hosts.inherit(&referenced.hosts);
            self.specs.extend_from_slice(&referenced.specs);
            self.upstream_cost = self.upstream_cost.sum(referenced.upstream_cost);
        } else {
            let cost = DnsExpansionCost::upstream(&spec)?;
            budget.charge(cost)?;
            self.upstream_cost = self.upstream_cost.sum(cost);
            self.specs.push(spec);
        }
        Ok(())
    }
}

fn topological_sort_dns_groups_by_bootstrap(groups: &Composed) -> io::Result<Vec<String>> {
    let mut dependencies = HashMap::new();
    for (name, group) in groups {
        let deps = group
            .specs
            .iter()
            .filter_map(|spec| spec.bootstrap_url())
            .filter(|url| groups.contains_key(*url))
            .map(String::from)
            .collect();
        dependencies.insert(name.clone(), deps);
    }
    dns_order(&dependencies, "bootstrap")
}
