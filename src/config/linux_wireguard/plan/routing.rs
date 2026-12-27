use super::*;

pub(super) fn protected_routes(source: &LinuxWireguardConfig) -> io::Result<Vec<ProtectedRoute>> {
    let mut routes = interface_routes(source)?;
    for local in &source.local_routes {
        routes.push(local_route(local, &source.interfaces)?);
    }
    routes.sort_by_key(|r| r.prefix);
    if routes.windows(2).any(|p| p[0].prefix == p[1].prefix) {
        return Err(invalid(
            "ambiguous Linux WireGuard protected route ownership",
        ));
    }
    Ok(routes)
}
fn interface_routes(source: &LinuxWireguardConfig) -> io::Result<Vec<ProtectedRoute>> {
    let mut routes = Vec::new();
    for interface in &source.interfaces {
        for prefix in &interface.routes {
            routes.push(ProtectedRoute {
                prefix: canonical_network(*prefix)?,
                device_name: interface.device_name.clone(),
                gateway: None,
                output_only: false,
            });
        }
    }
    Ok(routes)
}
fn local_route(
    local: &LinuxWireguardLocalRoute,
    interfaces: &[LinuxWireguardInterfaceConfig],
) -> io::Result<ProtectedRoute> {
    if !valid_link_name(&local.device_name)
        || interfaces
            .iter()
            .any(|i| i.device_name == local.device_name)
    {
        return Err(invalid("invalid Linux WireGuard local route device"));
    }
    validate_gateway(local.prefix, local.gateway)?;
    Ok(ProtectedRoute {
        prefix: canonical_network(local.prefix)?,
        device_name: local.device_name.clone(),
        gateway: local.gateway,
        output_only: local.output_only,
    })
}
pub(super) fn validate_generation(
    interfaces: &[LinuxWireguardInterfacePlan],
    table: u32,
) -> io::Result<()> {
    check_budget(interfaces)?;
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut tables = BTreeSet::from([table]);
    let mut marks = BTreeSet::new();
    for interface in interfaces {
        let s = &interface.scope;
        if !names.insert(&s.device_name)
            || !keys.insert(interface.public_key.0)
            || !ports.insert(s.listen_port)
            || !tables.insert(s.underlay_table)
            || !marks.insert(s.underlay_mark)
        {
            return Err(invalid(
                "duplicate Linux WireGuard interface, key, listen socket, table or mark",
            ));
        }
    }
    Ok(())
}

fn check_budget(interfaces: &[LinuxWireguardInterfacePlan]) -> io::Result<()> {
    let prefixes = interfaces[0].scope.routing.source_routes.len()
        + interfaces[0].scope.routing.protected_routes.len()
        + interfaces
            .iter()
            .map(|i| {
                i.scope.underlay_routes.len()
                    + i.peers.iter().map(|p| p.allowed_ips.len()).sum::<usize>()
            })
            .sum::<usize>();
    if prefixes > 1024 {
        return Err(invalid(
            "native WireGuard generation prefix budget exceeded",
        ));
    }
    Ok(())
}

type CompiledSources = (Vec<SourceRoute>, Vec<String>);

pub(super) fn compile_sources(
    local: Vec<LinuxWireguardLocalSource>,
    interfaces: &[LinuxWireguardInterfacePlan],
) -> io::Result<CompiledSources> {
    let mut sources = server_routes(interfaces);
    let mut devices = BTreeSet::new();
    for source in local {
        validate_local_source(&source, interfaces)?;
        devices.insert(source.device_name.clone());
        for prefix in source.prefixes {
            sources.push(SourceRoute {
                prefix: canonical_network(prefix)?,
                device_name: source.device_name.clone(),
            });
        }
    }
    sort_sources(&mut sources)?;
    Ok((sources, devices.into_iter().collect()))
}
fn server_routes(interfaces: &[LinuxWireguardInterfacePlan]) -> Vec<SourceRoute> {
    let mut sources = Vec::new();
    for interface in interfaces
        .iter()
        .filter(|i| i.scope.role == LinuxWireguardRole::Server)
    {
        for peer in &interface.peers {
            for prefix in &peer.allowed_ips {
                sources.push(SourceRoute {
                    prefix: *prefix,
                    device_name: interface.scope.device_name.clone(),
                });
            }
        }
    }
    sources
}
fn sort_sources(sources: &mut Vec<SourceRoute>) -> io::Result<()> {
    sources.sort_by(|a, b| {
        a.prefix
            .cmp(&b.prefix)
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    if sources
        .windows(2)
        .any(|p| p[0].prefix == p[1].prefix && p[0].device_name != p[1].device_name)
    {
        return Err(invalid("ambiguous native ingress source-prefix ownership"));
    }
    sources.dedup();
    Ok(())
}
fn validate_local_source(
    source: &LinuxWireguardLocalSource,
    interfaces: &[LinuxWireguardInterfacePlan],
) -> io::Result<()> {
    if !valid_link_name(&source.device_name)
        || source.prefixes.is_empty()
        || source.prefixes.len() > MAX_PREFIXES
        || interfaces
            .iter()
            .any(|i| i.scope.device_name == source.device_name)
    {
        return Err(invalid("invalid native local source scope"));
    }
    validate_egress(source, &interfaces[0].scope)
}
fn validate_egress(source: &LinuxWireguardLocalSource, scope: &Scope) -> io::Result<()> {
    for prefix in &source.prefixes {
        let prefix = canonical_network(*prefix)?;
        if !scope.routing.protected_routes.iter().any(|route| {
            !route.output_only
                && route.device_name == source.device_name
                && contains(route.prefix, prefix)
        }) {
            return Err(invalid(
                "native local source requires a corresponding egress route on its interface",
            ));
        }
    }
    Ok(())
}
