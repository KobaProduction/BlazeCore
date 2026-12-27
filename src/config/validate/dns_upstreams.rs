use super::*;
use std::io;

pub(super) const MAX_DNS_CLIENT_NODES: usize = 65_536;

pub(super) fn expand_dns_specs(
    specs: &[DnsServerSpec],
    bindings: &Bindings<'_>,
    names: &HashSet<&str>,
    remaining: &mut usize,
) -> io::Result<Vec<ExpandedDnsSpec>> {
    specs
        .iter()
        .map(|spec| expand(spec, bindings, names, remaining))
        .collect()
}

fn expand(
    spec: &DnsServerSpec,
    bindings: &Bindings<'_>,
    names: &HashSet<&str>,
    remaining: &mut usize,
) -> io::Result<ExpandedDnsSpec> {
    let parsed = parse_upstream(spec)?;
    let client_chains = chains(spec, bindings, remaining)?;
    check_transport(&parsed, &client_chains)?;
    check_wireguard(&parsed, spec, &client_chains)?;
    check_bootstrap(spec.bootstrap_url(), names)?;
    Ok(ExpandedDnsSpec {
        policy: spec.policy(),
        url: spec.url().to_string(),
        server_name: spec.server_name().map(String::from),
        client_chains,
        bootstrap_url: spec.bootstrap_url().map(String::from),
        ip_strategy: spec.ip_strategy(),
        timeout_secs: spec.timeout_secs(),
        connect_timeout_secs: spec.connect_timeout_secs(),
        attempts: spec.attempts(),
        native_cache_secs: spec.native_cache_secs().unwrap_or(0),
    })
}

fn parse_upstream(spec: &DnsServerSpec) -> io::Result<ParsedDnsUrl> {
    let parsed = ParsedDnsUrl::parse_with_server_name(spec.url(), spec.server_name())
        .map_err(|e| io::Error::other(e.to_string()))?;
    if spec.native_cache_secs().is_some() && !matches!(parsed, ParsedDnsUrl::System) {
        return Err(io::Error::other(
            "native_cache_secs is only supported for system DNS resolver",
        ));
    }
    Ok(parsed)
}

fn chains(
    spec: &DnsServerSpec,
    bindings: &Bindings<'_>,
    remaining: &mut usize,
) -> io::Result<Vec<ResolvedClientChain>> {
    let mut chains = Vec::new();
    for chain in spec.client_chains().iter() {
        let mut budget =
            NodeBudget::with_aggregate_limit(*remaining, PlanError::DnsClientNodeLimit);
        let expanded = compiler::compile_chain_with_budget(
            chain.hops.clone(),
            bindings.clients,
            bindings.pems,
            bindings.limits,
            &mut budget,
        )?;
        *remaining -= budget.nodes();
        chains.push(expanded);
    }
    Ok(chains)
}

fn check_transport(parsed: &ParsedDnsUrl, chains: &[ResolvedClientChain]) -> io::Result<()> {
    if chains.is_empty() {
        return Ok(());
    }
    if matches!(parsed, ParsedDnsUrl::System) {
        return Err(io::Error::other(
            "client_chain is not supported for system DNS resolver",
        ));
    }
    if chains
        .iter()
        .all(|chain| crate::config::composition::direct_only(&chain.hops))
    {
        return Ok(());
    }
    reject_indirect(parsed)
}

fn reject_indirect(parsed: &ParsedDnsUrl) -> io::Result<()> {
    let protocol = match parsed {
        ParsedDnsUrl::Udp { .. } => "UDP",
        ParsedDnsUrl::H3 { .. } => "H3",
        _ => return Ok(()),
    };
    Err(io::Error::other(format!(
        "{protocol} DNS only supports direct client_chain (for bind_interface)"
    )))
}

fn check_wireguard(
    parsed: &ParsedDnsUrl,
    spec: &DnsServerSpec,
    chains: &[ResolvedClientChain],
) -> io::Result<()> {
    if chains.iter().any(chain_uses_wireguard)
        && (parsed.has_hostname() || spec.bootstrap_url().is_some())
    {
        return Err(crate::config::types::wireguard::invalid(
            "WireGuard DNS requires a literal upstream IP and no bootstrap_url",
        ));
    }
    Ok(())
}

fn check_bootstrap(url: Option<&str>, names: &HashSet<&str>) -> io::Result<()> {
    let Some(url) = url else { return Ok(()) };
    if names.contains(url) {
        return Ok(());
    }
    let parsed = ParsedDnsUrl::parse(url)
        .map_err(|e| io::Error::other(format!("invalid bootstrap_url '{url}': {e}")))?;
    if parsed.has_hostname() {
        return Err(io::Error::other(format!(
            "bootstrap_url '{url}' contains hostname - must use IP address or dns_group name"
        )));
    }
    Ok(())
}
