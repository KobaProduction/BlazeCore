//! Verify routing policy for marked WireGuard UDP and unmarked protected IP.

use std::io;

use futures::{StreamExt, TryStreamExt};
use ipnetwork::IpNetwork;
use rtnetlink::{
    Handle, IpVersion,
    packet_route::{
        AddressFamily,
        link::LinkFlags,
        route::{RouteAttribute, RouteCacheInfo, RouteMessage, RouteType},
        rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
    },
};

use crate::config::linux_wireguard::LinuxWireguardInterfacePlan;

use super::super::routes;
use super::scope::{LOCAL_TABLE, MAIN_TABLE, destination, route_table, timeout_routes};

mod rules;
#[cfg(test)]
use rules::may_match_mark;
use rules::{check_rules, check_unmarked_rules};

const MAX_RULES: usize = 64;

pub(super) async fn validate(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    underlay: u32,
) -> io::Result<()> {
    check_loopback(handle).await?;

    for (version, family) in [
        (IpVersion::V4, AddressFamily::Inet),
        (IpVersion::V6, AddressFamily::Inet6),
    ] {
        let rules = read_rules(handle, version).await?;
        check_policy(plan, family, &rules)?;
        check_underlay_table(handle, family, plan, underlay).await?;
        check_protected_table(handle, family, plan).await?;
    }
    Ok(())
}

async fn check_underlay_table(
    handle: &Handle,
    family: AddressFamily,
    plan: &LinuxWireguardInterfacePlan,
    underlay: u32,
) -> io::Result<()> {
    let scope = &plan.scope;
    check_table(
        handle,
        family,
        scope.underlay_table,
        &scope.underlay_routes,
        underlay,
    )
    .await
}

async fn read_rules(handle: &Handle, version: IpVersion) -> io::Result<Vec<RuleMessage>> {
    let rules = routes::request(
        handle
            .rule()
            .get(version)
            .execute()
            .take(MAX_RULES + 1)
            .try_collect::<Vec<_>>(),
    )
    .await?;
    if rules.len() > MAX_RULES {
        return Err(unsupported(
            "operator WireGuard routing policy has too many rules",
        ));
    }
    Ok(rules)
}
fn check_policy(
    plan: &LinuxWireguardInterfacePlan,
    family: AddressFamily,
    rules: &[RuleMessage],
) -> io::Result<()> {
    let scope = &plan.scope;
    check_rules(rules, scope.underlay_mark, scope.underlay_table)?;
    if scope
        .routes
        .iter()
        .any(|route| route.is_ipv4() == (family == AddressFamily::Inet))
    {
        check_unmarked_rules(rules, scope.routing.protected_table)?;
    }
    Ok(())
}

#[derive(Default)]
struct RouteInventory {
    terminal: bool,
    matched: Vec<IpNetwork>,
}

impl RouteInventory {
    fn record(&mut self, route: GuardRoute, error: &'static str) -> io::Result<()> {
        match route {
            GuardRoute::Unreachable if !self.terminal => self.terminal = true,
            GuardRoute::Underlay(prefix) if !self.matched.contains(&prefix) => {
                self.matched.push(prefix)
            }
            _ => return Err(unsupported(error)),
        }
        Ok(())
    }
    fn require_complete(self, count: usize, error: &'static str) -> io::Result<()> {
        if !self.terminal || self.matched.len() != count {
            return Err(unsupported(error));
        }
        Ok(())
    }
}

async fn check_table(
    handle: &Handle,
    family: AddressFamily,
    table: u32,
    prefixes: &[crate::config::linux_wireguard::LinuxWireguardUnderlayRoute],
    underlay: u32,
) -> io::Result<()> {
    let query = table_query(family, table);
    let count = prefixes
        .iter()
        .filter(|r| r.prefix.is_ipv4() == (family == AddressFamily::Inet))
        .count();
    timeout_routes(async {
        let mut routes = handle.route().get(query).execute();
        let mut inventory = RouteInventory::default();
        let mut inspected = 0;
        while let Some(route) = routes.try_next().await.map_err(io::Error::other)? {
            count_underlay(&mut inspected)?;
            if route_table(&route) == table && route.header.address_family == family {
                record_underlay(&mut inventory, guard_route(&route, prefixes, underlay)?)?;
            }
        }
        require_underlay(inventory, count)
    })
    .await
}

fn table_query(family: AddressFamily, table: u32) -> RouteMessage {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    query.header.table = u8::try_from(table).unwrap_or(0);
    query.attributes.push(RouteAttribute::Table(table));
    query
}
fn count_underlay(inspected: &mut usize) -> io::Result<()> {
    *inspected += 1;
    if *inspected > 4096 {
        return Err(unsupported(
            "operator WireGuard underlay route inspection exceeded its limit",
        ));
    }
    Ok(())
}
fn record_underlay(inventory: &mut RouteInventory, route: GuardRoute) -> io::Result<()> {
    inventory.record(
        route,
        "operator WireGuard underlay table contains duplicate routes",
    )
}
fn require_underlay(inventory: RouteInventory, count: usize) -> io::Result<()> {
    inventory.require_complete(
        count,
        "operator WireGuard underlay table does not enforce its scope",
    )
}

enum GuardRoute {
    Unreachable,
    Underlay(IpNetwork),
}

fn guard_route(
    route: &RouteMessage,
    prefixes: &[crate::config::linux_wireguard::LinuxWireguardUnderlayRoute],
    underlay: u32,
) -> io::Result<GuardRoute> {
    validate_route_shape(route)?;
    if terminal(route) {
        return Ok(GuardRoute::Unreachable);
    }
    if route.header.kind == RouteType::Unicast
        && route.attributes.contains(&RouteAttribute::Oif(underlay))
        && route_metric(route) == 100
    {
        let prefix = destination(route)?;
        if prefixes
            .iter()
            .any(|expected| expected.prefix == prefix && gateway(route) == expected.gateway)
        {
            return Ok(GuardRoute::Underlay(prefix));
        }
    }
    Err(unsupported(
        "operator WireGuard underlay table contains an unexpected route",
    ))
}

fn route_metric(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|a| {
            if let RouteAttribute::Priority(n) = a {
                Some(*n)
            } else {
                None
            }
        })
        .unwrap_or(0)
}
fn gateway(route: &RouteMessage) -> Option<std::net::IpAddr> {
    use rtnetlink::packet_route::route::RouteAddress;
    route.attributes.iter().find_map(|a| match a {
        RouteAttribute::Gateway(RouteAddress::Inet(a)) => Some((*a).into()),
        RouteAttribute::Gateway(RouteAddress::Inet6(a)) => Some((*a).into()),
        _ => None,
    })
}
async fn check_loopback(handle: &Handle) -> io::Result<()> {
    let mut links = handle.link().get().match_index(1).execute();
    let link = routes::request(links.try_next())
        .await?
        .ok_or_else(|| unsupported("native route guard requires the loopback interface"))?;
    if link.header.index != 1 || !link.header.flags.contains(LinkFlags::Loopback) {
        return Err(unsupported(
            "native route guard requires loopback at index 1",
        ));
    }
    Ok(())
}

fn terminal(route: &RouteMessage) -> bool {
    route.header.destination_prefix_length == 0
        && route.header.kind == RouteType::Unreachable
        && route_metric(route) == 32760
        && route.attributes.iter().all(|attribute| match attribute {
            RouteAttribute::Gateway(_) => false,
            RouteAttribute::Oif(index) => {
                route.header.address_family == AddressFamily::Inet6 && *index == 1
            }
            _ => true,
        })
}

struct ExpectedRoute {
    prefix: IpNetwork,
    gateway: Option<std::net::IpAddr>,
    index: u32,
}

async fn expected_routes(
    handle: &Handle,
    family: AddressFamily,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<Vec<ExpectedRoute>> {
    let mut expected = Vec::new();
    for route in &plan.scope.routing.protected_routes {
        if route.prefix.is_ipv4() != (family == AddressFamily::Inet) {
            continue;
        }
        let link = routes::link(handle, &route.device_name)
            .await?
            .ok_or_else(|| unsupported("protected native route device is missing"))?;
        expected.push(ExpectedRoute {
            prefix: route.prefix,
            gateway: route.gateway,
            index: link.header.index,
        });
    }
    Ok(expected)
}

async fn check_protected_table(
    handle: &Handle,
    family: AddressFamily,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<()> {
    let expected = expected_routes(handle, family, plan).await?;
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    let mut replies = handle.route().get(query).execute();
    let mut inventory = RouteInventory::default();
    let mut inspected = 0;
    while let Some(route) = routes::request(replies.try_next()).await? {
        count_protected(&mut inspected)?;
        if route_table(&route) != plan.scope.routing.protected_table {
            continue;
        }
        record_protected(&mut inventory, &route, &expected)?;
    }
    inventory.require_complete(
        expected.len(),
        "protected native table requires every configured route and unreachable fallback",
    )
}

fn count_protected(inspected: &mut usize) -> io::Result<()> {
    *inspected += 1;
    if *inspected > 4096 {
        return Err(unsupported("protected route table limit exceeded"));
    }
    Ok(())
}

fn record_protected(
    inventory: &mut RouteInventory,
    route: &RouteMessage,
    expected: &[ExpectedRoute],
) -> io::Result<()> {
    let error = "protected table contains an unexpected native route";
    validate_route_shape(route)?;
    if terminal(route) {
        return inventory.record(GuardRoute::Unreachable, error);
    }
    let prefix = destination(route)?;
    let valid = expected.iter().any(|e| {
        e.prefix == prefix
            && e.gateway == gateway(route)
            && route.attributes.contains(&RouteAttribute::Oif(e.index))
    });
    if !valid || route.header.kind != RouteType::Unicast || route_metric(route) != 100 {
        return Err(unsupported(error));
    }
    inventory.record(GuardRoute::Underlay(prefix), error)
}

fn validate_route_shape(route: &RouteMessage) -> io::Result<()> {
    if route.header.source_prefix_length != 0
        || route.header.tos != 0
        || !route
            .header
            .flags
            .difference(rtnetlink::packet_route::route::RouteFlags::Linkdown)
            .is_empty()
        || !route.attributes.iter().all(valid_attribute)
    {
        return Err(unsupported("unsupported native protected route qualifiers"));
    }
    Ok(())
}

fn valid_attribute(a: &RouteAttribute) -> bool {
    matches!(
        a,
        RouteAttribute::Destination(_)
            | RouteAttribute::Table(_)
            | RouteAttribute::Oif(_)
            | RouteAttribute::Gateway(_)
            | RouteAttribute::Priority(_)
            | RouteAttribute::PrefSource(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::CacheInfo(RouteCacheInfo {
                expires: 0,
                error: 0,
                ..
            })
    )
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests;
