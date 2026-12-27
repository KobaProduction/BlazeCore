use super::*;
use crate::config::{ResolvedConfig, tun::TunStack};

pub(super) fn bridge_tun<'a>(
    configs: &'a mut [crate::config::ResolvedConfig],
    bridge: &LinuxWireguardPacketBridge,
) -> io::Result<&'a mut crate::config::resolved::ResolvedTunConfig> {
    let mut matched = configs.iter_mut().filter_map(|config| {
        let ResolvedConfig::TunServer(tun) = config else {
            return None;
        };
        (tun.device_name.as_ref() == Some(&bridge.device_name)).then_some(tun)
    });
    let tun = matched
        .next()
        .ok_or_else(|| invalid("Linux WireGuard packet bridge requires a matching raw IP TUN"))?;
    if matched.next().is_some()
        || tun.stack != TunStack::RawIp
        || tun.auto_route
        || tun.packet_information.unwrap_or(false)
        || tun.mtu != bridge.mtu
    {
        return Err(invalid(
            "Linux WireGuard packet bridge requires one matching raw-IP TUN without packet framing and with the declared MTU",
        ));
    }
    Ok(tun)
}
pub(super) fn validate_packet_bridge(interfaces: &[LinuxWireguardInterfacePlan]) -> io::Result<()> {
    let scope = &interfaces[0].scope;
    let Some(bridge) = &scope.routing.packet_bridge else {
        return Ok(());
    };
    let name = &bridge.device_name;
    if !valid_link_name(name)
        || bridge.mtu < 576
        || interfaces
            .iter()
            .any(|i| i.scope.device_name == *name || i.scope.underlay_device == *name)
    {
        return Err(invalid(
            "invalid Linux WireGuard packet bridge interface or MTU",
        ));
    }
    validate_routes(scope, name)
}
fn validate_routes(scope: &Scope, name: &str) -> io::Result<()> {
    let routes: Vec<_> = scope
        .routing
        .protected_routes
        .iter()
        .filter(|route| route.device_name == name)
        .collect();
    let sources = bridge_sources(scope, name);
    if routes.is_empty()
        || routes.len() != sources.len()
        || routes
            .iter()
            .any(|r| invalid_route(scope, name, r, &sources))
    {
        return Err(invalid(
            "Linux WireGuard packet bridge requires matching on-link routes and source prefixes",
        ));
    }
    Ok(())
}

fn bridge_sources(scope: &Scope, name: &str) -> Vec<IpNetwork> {
    scope
        .routing
        .source_routes
        .iter()
        .filter(|route| route.device_name == name)
        .map(|route| route.prefix)
        .collect()
}

fn invalid_route(scope: &Scope, name: &str, route: &ProtectedRoute, sources: &[IpNetwork]) -> bool {
    route.gateway.is_some()
        || route.output_only
        || !sources.contains(&route.prefix)
        || !bridge_route_has_source_scope(scope, name, route.prefix)
}
fn bridge_route_has_source_scope(scope: &Scope, bridge: &str, prefix: IpNetwork) -> bool {
    if prefix.prefix() == 0 {
        return scope
            .bridge_return_sites(bridge, prefix.is_ipv4())
            .next()
            .is_some();
    }
    !scope
        .routing
        .source_routes
        .iter()
        .any(|source| source.device_name != bridge && overlaps(source.prefix, prefix))
}

pub(super) fn validate_packet_tun_sources(
    scope: &Scope,
    bridge: &str,
    sources: &[IpNetwork],
) -> io::Result<()> {
    if sources.is_empty()
        || sources
            .iter()
            .any(|prefix| !has_authority(scope, bridge, *prefix))
    {
        return Err(invalid(
            "packet bridge TUN source_prefixes require a native source authority and an unambiguous protected return route",
        ));
    }
    validate_default_routes(scope, bridge, sources)
}

fn validate_default_routes(scope: &Scope, bridge: &str, sources: &[IpNetwork]) -> io::Result<()> {
    if scope.routing.protected_routes.iter().any(|route| {
        route.device_name == bridge
            && route.prefix.prefix() == 0
            && !sources
                .iter()
                .any(|site| site.is_ipv4() == route.prefix.is_ipv4())
    }) {
        return Err(invalid(
            "each packet bridge default route requires native site sources in its address family",
        ));
    }
    Ok(())
}

fn has_authority(scope: &Scope, bridge: &str, prefix: IpNetwork) -> bool {
    scope.routing.source_routes.iter().any(|authority| {
        authority.device_name != bridge
            && contains(authority.prefix, prefix)
            && has_bridge_return_route(scope, authority, prefix)
    })
}
pub(super) fn has_bridge_return_route(
    scope: &Scope,
    authority: &SourceRoute,
    prefix: IpNetwork,
) -> bool {
    let Some(route) = scope
        .routing
        .protected_routes
        .iter()
        .filter(|route| contains(route.prefix, prefix))
        .max_by_key(|route| route.prefix.prefix())
    else {
        return false;
    };
    !route.output_only
        && route.device_name == authority.device_name
        && !scope.routing.protected_routes.iter().any(|more_specific| {
            contains(prefix, more_specific.prefix)
                && (more_specific.output_only || more_specific.device_name != route.device_name)
        })
}
