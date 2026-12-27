use super::*;
pub(in crate::desktop::linux) async fn preflight(handle: &Handle, spec: &Spec) -> io::Result<()> {
    if link(handle, &spec.name).await?.is_some() {
        return Err(invalid(
            "managed TUN refuses to attach to an existing interface",
        ));
    }
    for ipv6 in [false, true] {
        preflight_family(handle, spec, ipv6).await?;
    }
    Ok(())
}
async fn preflight_family(handle: &Handle, spec: &Spec, ipv6: bool) -> io::Result<()> {
    let configured = families(spec).any(|family| family == ipv6);
    for rule in rules(handle, ipv6).await? {
        if configured {
            check_rule(&rule, spec, ipv6)?;
        }
        check_mark_reservation(&rule, spec)?;
    }
    let routes = dump(handle, ipv6).await?;
    if configured {
        check_redirect_gateways(&routes, spec)?;
    }
    check_overlaps(&routes, spec)?;
    if configured && routes.iter().any(|route| table(route) == spec.linux.table) {
        return Err(invalid("managed TUN routing table is not empty"));
    }
    Ok(())
}
fn check_rule(rule: &RuleMessage, spec: &Spec, ipv6: bool) -> io::Result<()> {
    check_precedence(rule, spec)?;
    if has_fallback(spec, ipv6)
        && rule
            .attributes
            .contains(&RuleAttribute::Priority(FALLBACK_PRIORITY))
    {
        return Err(invalid(
            "managed TUN fallback priority 32768 is already in use; stop the conflicting routing manager",
        ));
    }
    if references_reservation(rule, spec) {
        return Err(invalid(
            "managed TUN rule priority or routing table is already referenced",
        ));
    }
    Ok(())
}
fn check_overlaps(routes: &[RouteMessage], spec: &Spec) -> io::Result<()> {
    for route in routes {
        if route.header.destination_prefix_length == 0 {
            continue;
        }
        for existing in destinations(route) {
            let existing = existing?;
            if spec
                .addresses
                .iter()
                .any(|owned| owned.contains(existing.ip()) || existing.contains(owned.ip()))
            {
                return Err(invalid(format!(
                    "managed TUN subnet overlaps existing route {existing}"
                )));
            }
        }
    }
    Ok(())
}
pub(in crate::desktop::linux) fn check_mark_reservation(
    rule: &RuleMessage,
    spec: &Spec,
) -> io::Result<()> {
    let mask = mark_mask(rule);
    // Dumps omit zero-valued marks, but their masks still select reserved bits, even when inverted.
    if mask & spec.linux.mark_mask != 0 {
        return Err(invalid(
            "managed TUN mark reservation conflicts with an existing rule",
        ));
    }
    Ok(())
}
fn mark_mask(rule: &RuleMessage) -> u32 {
    let mark = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::FwMark(mark) => Some(*mark),
            _ => None,
        })
        .unwrap_or(0);
    rule.attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::FwMask(mask) => Some(*mask),
            _ => None,
        })
        .unwrap_or(if mark == 0 { 0 } else { u32::MAX })
}
fn conflicts(attributes: &[RouteAttribute], spec: &Spec) -> bool {
    attributes.iter().any(|attribute| {
        let gateway = match attribute {
            RouteAttribute::Gateway(RouteAddress::Inet(ip))
            | RouteAttribute::Via(RouteVia::Inet(ip)) => IpAddr::V4(*ip),
            RouteAttribute::Gateway(RouteAddress::Inet6(ip))
            | RouteAttribute::Via(RouteVia::Inet6(ip)) => IpAddr::V6(*ip),
            RouteAttribute::MultiPath(hops) => {
                return hops.iter().any(|hop| conflicts(&hop.attributes, spec));
            }
            // Opaque nexthop objects cannot establish exclusive ownership of the route marker.
            RouteAttribute::NhId(_) => return true,
            _ => return false,
        };
        spec.redirect_gateway(gateway.is_ipv6()) == Some(gateway)
    })
}
pub(in crate::desktop::linux) fn check_redirect_gateways(
    routes: &[RouteMessage],
    spec: &Spec,
) -> io::Result<()> {
    if spec.redirect
        && routes
            .iter()
            .any(|route| table(route) != spec.linux.table && conflicts(&route.attributes, spec))
    {
        return Err(invalid(
            "auto_redirect requires exclusive virtual peer gateways and does not support nexthop-object routes",
        ));
    }
    Ok(())
}
pub(super) fn check_precedence(rule: &RuleMessage, spec: &Spec) -> io::Result<()> {
    let priority = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .unwrap_or(0);
    let local = is_local_rule(rule, priority);
    if priority < spec.linux.rule_priority && !local {
        return Err(invalid(
            "managed capture does not support preceding foreign policy rules; configure an explicit nonconflicting rule_priority",
        ));
    }
    Ok(())
}
fn is_local_rule(rule: &RuleMessage, priority: u32) -> bool {
    rule.header.action == RuleAction::ToTable
        && rule.header.src_len == 0
        && rule.header.dst_len == 0
        && rule.header.tos == 0
        && rule.header.flags.is_empty()
        && priority == 0
        && (rule.header.table == 255 || rule.attributes.contains(&RuleAttribute::Table(255)))
        && rule.attributes.iter().all(|attribute| {
            matches!(
                attribute,
                RuleAttribute::Table(255)
                    | RuleAttribute::Priority(0)
                    | RuleAttribute::SuppressPrefixLen(u32::MAX)
                    | RuleAttribute::Protocol(RouteProtocol::Kernel)
            )
        })
}
