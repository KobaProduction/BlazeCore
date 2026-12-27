use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt;
#[cfg(feature = "flow-stack")]
use ipnetwork::IpNetwork;
#[cfg(feature = "flow-stack")]
use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::{
    AddressFamily,
    link::{LinkAttribute, LinkMessage},
    route::{
        RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RoutePreference, RouteProtocol,
        RouteScope,
    },
    rule::{RuleAction, RuleAttribute, RuleMessage},
};
#[cfg(feature = "flow-stack")]
use rtnetlink::packet_route::{
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags},
    link::LinkFlags,
    route::{RouteType, RouteVia},
};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};

use super::spec::Spec;
#[cfg(feature = "flow-stack")]
use super::spec::invalid;

const PROTOCOL: RouteProtocol = RouteProtocol::Other(233);
const FALLBACK_PRIORITY: u32 = 32768;

pub(super) async fn request<T>(
    future: impl std::future::Future<Output = Result<T, rtnetlink::Error>>,
) -> io::Result<T> {
    tokio::time::timeout(std::time::Duration::from_secs(10), future)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "netlink request timed out; completion requires reconciliation",
            )
        })?
        .map_err(io::Error::other)
}

pub(super) fn families(spec: &Spec) -> impl Iterator<Item = bool> + '_ {
    [false, true].into_iter().filter(|ipv6| {
        spec.addresses
            .iter()
            .any(|address| address.is_ipv6() == *ipv6)
    })
}

pub(super) async fn link(handle: &Handle, name: &str) -> io::Result<Option<LinkMessage>> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute()
            .try_next(),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "netlink link lookup timed out"))?
    {
        Ok(link) => Ok(link),
        Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => Ok(None),
        Err(error) => Err(io::Error::other(error)),
    }
}

pub(super) fn owned_link(link: &LinkMessage, index: u32, name: &str, alias: &str) -> bool {
    link.header.index == index
        && link
            .attributes
            .contains(&LinkAttribute::IfName(name.to_owned()))
        && link
            .attributes
            .contains(&LinkAttribute::IfAlias(alias.to_owned()))
}

pub(super) fn table(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(route.header.table))
}

#[cfg(feature = "flow-stack")]
pub(super) fn native_default(route: &RouteMessage) -> bool {
    table(route) == 254
        && route.header.kind == RouteType::Unicast
        && route.header.destination_prefix_length == 0
        && route.header.source_prefix_length == 0
        && route.header.tos == 0
        && !route.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                RouteAttribute::Source(_) | RouteAttribute::Iif(_) | RouteAttribute::Mark(_)
            )
        })
}

pub(super) async fn dump(handle: &Handle, ipv6: bool) -> io::Result<Vec<RouteMessage>> {
    let family = if ipv6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    };
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    let mut routes = request(handle.route().get(query).execute().try_collect::<Vec<_>>()).await?;
    // Unsupported families can fall back to an all-family kernel dump.
    routes.retain(|route| route.header.address_family == family);
    Ok(routes)
}

pub(super) async fn rules(handle: &Handle, ipv6: bool) -> io::Result<Vec<RuleMessage>> {
    request(
        handle
            .rule()
            .get(if ipv6 { IpVersion::V6 } else { IpVersion::V4 })
            .execute()
            .try_collect(),
    )
    .await
}

pub(super) fn rule(spec: &Spec, ipv6: bool) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = if ipv6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    };
    message.header.action = RuleAction::ToTable;
    message.attributes = vec![
        RuleAttribute::Table(spec.linux.table),
        RuleAttribute::Priority(spec.linux.rule_priority),
        RuleAttribute::FwMark(spec.linux.capture_mark),
        RuleAttribute::FwMask(spec.linux.mark_mask),
        RuleAttribute::Protocol(PROTOCOL),
    ];
    message
}

pub(super) fn fallback_rule(spec: &Spec, ipv6: bool) -> RuleMessage {
    let mut message = rule(spec, ipv6);
    // The kernel omits FRA_FWMARK when zero; the full mask still matches only zero.
    message.attributes = vec![
        RuleAttribute::Table(spec.linux.table),
        RuleAttribute::Priority(FALLBACK_PRIORITY),
        RuleAttribute::Iifname("lo".into()),
        RuleAttribute::FwMask(u32::MAX),
        RuleAttribute::Protocol(PROTOCOL),
    ];
    message
}

fn has_fallback(spec: &Spec, ipv6: bool) -> bool {
    spec.routes.iter().any(|route| route.is_ipv6() == ipv6)
}

#[cfg(feature = "flow-stack")]
fn configured_rules(spec: &Spec, ipv6: bool) -> Vec<RuleMessage> {
    let mut rules = vec![rule(spec, ipv6)];
    if has_fallback(spec, ipv6) {
        rules.push(fallback_rule(spec, ipv6));
    }
    rules
}

pub(super) fn same_rule(actual: &RuleMessage, expected: &RuleMessage) -> bool {
    let mut actual = actual.clone();
    let mut expected = expected.clone();
    normalize_rule(&mut actual);
    normalize_rule(&mut expected);
    // The kernel includes its default suppression value in dumps.
    actual
        .attributes
        .retain(|attribute| !matches!(attribute, RuleAttribute::SuppressPrefixLen(u32::MAX)));
    actual.header == expected.header
        && actual.attributes.len() == expected.attributes.len()
        && expected
            .attributes
            .iter()
            .all(|attribute| actual.attributes.contains(attribute))
}
fn normalize_rule(message: &mut RuleMessage) {
    // FRA_TABLE takes precedence; kernels differ in the compatibility header value.
    if message
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, RuleAttribute::Table(_)))
    {
        message.header.table = 0;
    }
}

#[cfg(feature = "flow-stack")]
mod preflight;
#[cfg(feature = "flow-stack")]
use preflight::check_precedence;
#[cfg(feature = "flow-stack")]
pub(super) use preflight::{check_mark_reservation, check_redirect_gateways, preflight};

fn references_reservation(rule: &RuleMessage, spec: &Spec) -> bool {
    rule.attributes
        .contains(&RuleAttribute::Priority(spec.linux.rule_priority))
        || (has_fallback(spec, rule.header.family == AddressFamily::Inet6)
            && rule
                .attributes
                .contains(&RuleAttribute::Priority(FALLBACK_PRIORITY)))
        || rule
            .attributes
            .contains(&RuleAttribute::Table(spec.linux.table))
        || u32::from(rule.header.table) == spec.linux.table
}

#[cfg(feature = "flow-stack")]
fn destinations(route: &RouteMessage) -> impl Iterator<Item = io::Result<IpNetwork>> + '_ {
    route.attributes.iter().filter_map(|attribute| {
        let address = match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(ip)) => IpAddr::V4(*ip),
            RouteAttribute::Destination(RouteAddress::Inet6(ip)) => IpAddr::V6(*ip),
            _ => return None,
        };
        Some(
            IpNetwork::new(address, route.header.destination_prefix_length)
                .map_err(io::Error::other),
        )
    })
}

#[cfg(feature = "flow-stack")]
fn has_next_hop(route: &RouteMessage) -> bool {
    route.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            RouteAttribute::Gateway(_)
                | RouteAttribute::Via(_)
                | RouteAttribute::MultiPath(_)
                | RouteAttribute::NhId(_)
        )
    })
}

pub(super) fn default_route(spec: &Spec, index: u32, ipv6: bool) -> RouteMessage {
    let mut route = base_route(spec, index, ipv6);
    if let Some(gateway) = spec.redirect_gateway(ipv6) {
        route
            .attributes
            .push(RouteAttribute::Gateway(match gateway {
                IpAddr::V4(ip) => RouteAddress::Inet(ip),
                IpAddr::V6(ip) => RouteAddress::Inet6(ip),
            }));
        route.header.scope = RouteScope::Universe;
        route.header.flags.insert(RouteFlags::Onlink);
    }
    route
}
fn base_route(spec: &Spec, index: u32, ipv6: bool) -> RouteMessage {
    if ipv6 {
        RouteMessageBuilder::<Ipv6Addr>::new()
            .table_id(spec.linux.table)
            .output_interface(index)
            .scope(RouteScope::Universe)
            .protocol(PROTOCOL)
            .build()
    } else {
        RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(spec.linux.table)
            .output_interface(index)
            .scope(RouteScope::Link)
            .protocol(PROTOCOL)
            .build()
    }
}

pub(super) fn same_route(actual: &RouteMessage, expected: &RouteMessage) -> bool {
    if table(actual) != table(expected) {
        return false;
    }
    let mut actual = actual.clone();
    let mut expected = expected.clone();
    normalize_route(&mut actual);
    normalize_route(&mut expected);
    actual.header == expected.header
        && actual.attributes.len() == expected.attributes.len()
        && expected
            .attributes
            .iter()
            .all(|attribute| actual.attributes.contains(attribute))
}
fn normalize_route(route: &mut RouteMessage) {
    route.header.table = 0;
    let ipv6 = route.header.address_family == AddressFamily::Inet6;
    // Dumps include table encoding, IPv6 defaults and dynamic cache statistics.
    route.attributes.retain(|attribute| match attribute {
        RouteAttribute::Table(_) => false,
        RouteAttribute::Priority(1024) | RouteAttribute::Preference(RoutePreference::Medium)
            if ipv6 =>
        {
            false
        }
        RouteAttribute::CacheInfo(info) if info.expires == 0 && info.error == 0 => false,
        _ => true,
    });
}

pub(super) async fn check_cleanup_routes(
    handle: &Handle,
    spec: &Spec,
    index: Option<u32>,
) -> io::Result<()> {
    for ipv6 in families(spec) {
        for route in dump(handle, ipv6).await? {
            if table(&route) == spec.linux.table
                && !index.is_some_and(|index| same_route(&route, &default_route(spec, index, ipv6)))
            {
                return Err(io::Error::other(
                    "managed TUN routing table was changed externally; refusing to forget it",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "flow-stack")]
mod setup;
#[cfg(feature = "flow-stack")]
pub(super) use setup::{check, configure};

pub(super) async fn remove_rules(handle: &Handle, spec: &Spec) -> io::Result<()> {
    for ipv6 in families(spec) {
        let expected_rules = [rule(spec, ipv6), fallback_rule(spec, ipv6)];
        for actual in rules(handle, ipv6).await? {
            if expected_rules
                .iter()
                .any(|expected| same_rule(&actual, expected))
            {
                request(handle.rule().del(actual).execute()).await?;
            } else if references_reservation(&actual, spec) {
                return Err(io::Error::other(
                    "managed TUN policy rule is changed or conflicting; refusing to remove it",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "flow-stack")]
pub(super) async fn on_link(handle: &Handle, index: u32) -> io::Result<Vec<IpNetwork>> {
    let mut networks = Vec::new();
    for ipv6 in [false, true] {
        for route in dump(handle, ipv6).await? {
            if !on_link_candidate(&route, index) {
                continue;
            }
            for network in destinations(&route) {
                networks.push(network?);
            }
        }
    }
    networks.sort();
    networks.dedup();
    Ok(networks)
}

#[cfg(feature = "flow-stack")]
fn on_link_candidate(route: &RouteMessage, index: u32) -> bool {
    table(route) == 254
        && route.header.kind == RouteType::Unicast
        && route.header.destination_prefix_length != 0
        && !route.attributes.contains(&RouteAttribute::Oif(index))
        && !has_next_hop(route)
}
