use super::*;
#[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
pub(super) fn reject_unavailable_wireguard_flows(
    validated: &mut ValidatedConfigs,
) -> std::io::Result<()> {
    use crate::config::wireguard::flow_stack_unavailable;
    use crate::control::catalog::CatalogNode;

    if validated
        .wireguard_endpoints
        .iter()
        .any(|device| device.traffic == crate::config::wireguard::WireguardTraffic::TcpUdp)
    {
        return Err(flow_stack_unavailable());
    }
    let Some(catalog) = &mut validated.catalog else {
        return Ok(());
    };
    for node in catalog.nodes.values_mut() {
        if let CatalogNode::Leaf(client) = node {
            crate::config::resolved_visit::visit_client(client, &mut reject_wireguard_client)?;
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
fn reject_wireguard_client(client: &mut ResolvedClientConfig) -> std::io::Result<()> {
    if client.protocol.is_wireguard() {
        return Err(crate::config::wireguard::flow_stack_unavailable());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", windows))]
pub(super) fn validate_native_flow_conflicts(validated: &ValidatedConfigs) -> std::io::Result<()> {
    #[cfg(windows)]
    if let Some(native) = &validated.windows_wireguard {
        validated
            .wireguard_endpoints
            .iter()
            .try_for_each(|device| native.check_flow(device))?;
    }
    #[cfg(target_os = "linux")]
    if let Some(native) = &validated.linux_wireguard {
        for device in &validated.wireguard_endpoints {
            native.check_flow(device)?;
        }
    }
    Ok(())
}

pub(super) const WINDOWS_NATIVE_PROCESS: &str =
    "global_settings.windows_wireguard requires the standalone Windows process";

pub(super) fn require_native_process<T>(
    requested: Option<&T>,
    supported: bool,
    message: &'static str,
) -> std::io::Result<()> {
    if requested.is_some() && !supported {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            message,
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn validate_windows_wireguard_capture(
    requested: bool,
    configs: &[ResolvedConfig],
) -> std::io::Result<()> {
    if requested
        && configs
            .iter()
            .any(|config| matches!(config, ResolvedConfig::TunServer(tun) if tun.auto_route))
    {
        return Err(crate::config::wireguard::invalid(
            "Windows WireGuardNT cannot coexist with managed TUN capture",
        ));
    }
    Ok(())
}

pub(super) fn resolve_rule_downloads(
    sources: Vec<crate::rule_set::RuleSource>,
    clients: &compiler::Groups,
    pems: &NamedPems,
    dns_names: &HashSet<&str>,
    limits: GlobalLimits,
) -> std::io::Result<Vec<crate::rule_set::ResolvedRuleSource>> {
    sources
        .into_iter()
        .map(|source| {
            let source = source
                .map_chain(|chain| compiler::compile_chain(chain.hops, clients, pems, limits))?;
            let download = source.download.as_ref().expect("remote source checked");
            if chain_uses_wireguard(&download.client_chain) {
                return Err(crate::rules::invalid(
                    "rule downloads cannot bootstrap through WireGuard devices",
                ));
            }
            check_download_url(&download.bootstrap_url, dns_names)?;
            Ok(source)
        })
        .collect()
}

fn check_download_url(url: &str, names: &HashSet<&str>) -> std::io::Result<()> {
    if names.contains(url) {
        return Ok(());
    }
    let parsed = ParsedDnsUrl::parse(url)
        .map_err(|_| crate::rules::invalid("invalid rule download bootstrap_url"))?;
    if parsed.has_hostname() {
        return Err(crate::rules::invalid(
            "rule download bootstrap_url requires an IP URL, system, or DNS group",
        ));
    }
    Ok(())
}
#[cfg(all(test, unix))]
pub(crate) fn validate_rule_bootstrap(
    configs: &[Config],
    sources: Vec<crate::rule_set::RuleSource>,
) -> std::io::Result<(GlobalLimits, Vec<crate::rule_set::ResolvedRuleSource>)> {
    validate_rule_bootstrap_with_browser(configs, sources, &Dialer::Native)
}

#[cfg(unix)]
pub(crate) fn validate_rule_bootstrap_with_browser(
    configs: &[Config],
    sources: Vec<crate::rule_set::RuleSource>,
    browser: &Dialer,
) -> std::io::Result<(GlobalLimits, Vec<crate::rule_set::ResolvedRuleSource>)> {
    let mut inputs = bootstrap::Inputs::default();
    for config in configs {
        inputs.insert(config)?;
    }
    let limits = inputs.limits.unwrap_or_default();
    let clients = compiler::Groups::direct(browser);
    let mut resolved = Vec::with_capacity(sources.len());
    for source in sources {
        let path = source.path.clone();
        let result = inputs.resolve(source, &clients, limits);
        resolved.push(result.map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("rule bootstrap {}: {error}", path.display()),
            )
        })?);
    }
    Ok((limits, resolved))
}

#[cfg(unix)]
mod bootstrap {
    use super::*;
    use crate::rule_set::{ResolvedRuleSource, RuleSource};
    use crate::rules::invalid;
    use std::io;

    #[derive(Default)]
    pub(super) struct Inputs<'a> {
        pub(super) limits: Option<GlobalLimits>,
        pems: NamedPems,
        names: HashSet<&'a str>,
    }
    impl<'a> Inputs<'a> {
        pub(super) fn insert(&mut self, config: &'a Config) -> io::Result<()> {
            match config {
                Config::GlobalSettings(settings) => {
                    settings.limits.validate()?;
                    if self.limits.replace(settings.limits).is_some() {
                        return Err(invalid("global_settings may only be specified once"));
                    }
                }
                Config::NamedPem(pem) => self.pem(pem)?,
                Config::DnsConfigGroup(group) => {
                    self.names.insert(&group.dns_group);
                }
                Config::ClientConfigGroup(group) => check_name(&group.client_group)?,
                Config::DirectOutbound(outbound) => check_name(&outbound.client_group)?,
                _ => {}
            }
            Ok(())
        }
        fn pem(&mut self, pem: &crate::config::NamedPem) -> io::Result<()> {
            let PemSource::Data(data) = &pem.source else {
                return Err(invalid(
                    "bootstrap PEM paths must be loaded before validation",
                ));
            };
            if self.pems.insert(pem.pem.clone(), data.clone()).is_some() {
                return Err(invalid("named pem already exists"));
            }
            Ok(())
        }
        pub(super) fn resolve(
            &self,
            source: RuleSource,
            clients: &compiler::Groups,
            limits: GlobalLimits,
        ) -> io::Result<ResolvedRuleSource> {
            let download = source.download.as_ref().expect("remote source checked");
            check_dns(&download.bootstrap_url, &self.names)?;
            for hop in download.client_chain.hops.iter() {
                for member in hop.selections() {
                    check_member(member)?;
                }
            }
            source
                .map_chain(|chain| compiler::compile_chain(chain.hops, clients, &self.pems, limits))
        }
    }
    fn check_name(name: &str) -> io::Result<()> {
        if name == "direct" {
            return Err(invalid("client group already exists: direct"));
        }
        Ok(())
    }
    fn check_dns(url: &str, names: &HashSet<&str>) -> io::Result<()> {
        if names.contains(url) {
            return Err(invalid(
                "named DNS groups are not supported for missing-cache bootstrap",
            ));
        }
        let dns = ParsedDnsUrl::parse(url).map_err(|_| invalid("invalid rule bootstrap_url"))?;
        if dns.has_hostname() || matches!(dns, ParsedDnsUrl::H3 { .. }) {
            return Err(invalid(
                "missing-cache bootstrap requires system or an IP-based UDP/TCP/TLS/HTTPS DNS URL",
            ));
        }
        Ok(())
    }
    fn check_member(member: &ConfigSelection<ClientConfig>) -> io::Result<()> {
        match member {
            ConfigSelection::GroupName(name) if name == "direct" => {}
            ConfigSelection::Config(client)
                if client.transport == Transport::Tcp
                    && !client.protocol.is_wireguard()
                    && client.control.is_none() => {}
            _ => {
                return Err(invalid(
                    "missing-cache bootstrap supports only direct and inline TCP clients; named client groups, selectors, WireGuard and QUIC are unsupported",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn direct_client(
    catalog: Option<&crate::control::catalog::CatalogDraft>,
) -> ClientConfig {
    let mut direct = ClientConfig::default();
    if let Some(catalog) = catalog {
        direct.control = Some(crate::control::catalog::MemberOrigin {
            name: std::sync::Arc::from("DIRECT"),
            path: Vec::new(),
            selection: catalog.selection.clone(),
        });
    }
    direct
}

pub(in crate::config) fn refresh_catalog_clients(
    validated: &mut ValidatedConfigs,
    groups: &compiler::Groups,
    catalog: &mut Option<crate::control::catalog::CatalogDraft>,
) -> std::io::Result<()> {
    if let Some(catalog) = catalog {
        groups.visit_clients(&mut |client| catalog.update_client(client));
        validated.visit_clients(&mut |client| {
            catalog.update_client(client);
            Ok(())
        })?;
    }
    Ok(())
}

fn wireguard_groups(validated: &ValidatedConfigs) -> HashSet<&str> {
    validated
        .dns_groups
        .iter()
        .filter(|group| {
            group
                .specs
                .iter()
                .any(|spec| spec.client_chains.iter().any(chain_uses_wireguard))
        })
        .map(|group| group.name.as_str())
        .collect()
}

pub(super) fn validate_wireguard_dns(validated: &ValidatedConfigs) -> std::io::Result<()> {
    let tunnel_dns = wireguard_groups(validated);
    if validated
        .remote_rules
        .iter()
        .filter_map(|source| source.download.as_ref())
        .any(|download| tunnel_dns.contains(download.bootstrap_url.as_str()))
    {
        return Err(crate::rules::invalid(
            "rule download bootstrap cannot depend on WireGuard",
        ));
    }
    check_bootstrap_dependencies(&validated.dns_groups, &tunnel_dns)
}

fn check_bootstrap_dependencies(
    groups: &[ExpandedDnsGroup],
    tunnel_dns: &HashSet<&str>,
) -> std::io::Result<()> {
    for group in groups {
        for spec in &group.specs {
            if spec
                .bootstrap_url
                .as_deref()
                .is_some_and(|name| tunnel_dns.contains(name))
            {
                return Err(crate::config::types::wireguard::invalid(
                    "DNS bootstrap cannot depend on a WireGuard-routed group",
                ));
            }
        }
    }
    Ok(())
}
