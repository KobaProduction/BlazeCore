use std::io;

use crate::config::composition::{clients, direct_only, invalid};
use crate::config::dns::{DnsRole, ExpandedDnsSpec, GroupPolicy};
use crate::dns::ParsedDnsUrl;

pub(super) fn validate(policy: &GroupPolicy, specs: &[ExpandedDnsSpec]) -> io::Result<()> {
    if policy.enable_parallel_query && specs.len() > 128 {
        return Err(invalid("parallel DNS group exceeds 128 upstreams"));
    }
    for spec in specs {
        crate::dns::validate_domains(&spec.policy.domains)?;
    }
    for role in &policy.roles {
        validate_role(*role, specs)?;
    }
    Ok(())
}

fn validate_role(role: DnsRole, specs: &[ExpandedDnsSpec]) -> io::Result<()> {
    if specs.is_empty() {
        return Err(invalid("DNS role must have an upstream"));
    }
    for spec in specs {
        match role {
            DnsRole::Routing | DnsRole::Proxy => require_proxy(spec)?,
            DnsRole::ProxyBootstrap => require_bootstrap(spec)?,
            DnsRole::Direct => require_direct(spec)?,
        }
    }
    Ok(())
}

fn require_proxy(spec: &ExpandedDnsSpec) -> io::Result<()> {
    if spec.client_chains.is_empty() {
        return Err(invalid(
            "proxy and routing DNS require a proxy client_chain",
        ));
    }
    for chain in &spec.client_chains {
        if chain
            .hops
            .iter()
            .flat_map(clients)
            .any(|c| c.protocol.is_direct())
        {
            return Err(invalid(
                "proxy and routing DNS must not contain a direct path",
            ));
        }
    }
    Ok(())
}

fn require_direct(spec: &ExpandedDnsSpec) -> io::Result<()> {
    if spec
        .client_chains
        .iter()
        .all(|chain| direct_only(&chain.hops))
    {
        return Ok(());
    }
    Err(invalid("direct DNS requires a direct path"))
}

fn require_bootstrap(spec: &ExpandedDnsSpec) -> io::Result<()> {
    require_direct(spec)?;
    let parsed = ParsedDnsUrl::parse(&spec.url).map_err(io::Error::other)?;
    if matches!(parsed, ParsedDnsUrl::System)
        || parsed.has_hostname()
        || spec.bootstrap_url.is_some()
    {
        return Err(invalid(
            "proxy_bootstrap requires literal DNS endpoints without bootstrap_url",
        ));
    }
    Ok(())
}
