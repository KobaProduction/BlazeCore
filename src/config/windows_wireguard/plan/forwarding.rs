use super::*;
pub(super) fn validate_packet_bridge(
    bridge: &mut Bridge,
    rules: &[Rule],
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    bridge.adapter_guid = bridge_adapter(bridge, interfaces)?.to_string();
    if !rules.iter().any(|r| r.ingress_guid == bridge.adapter_guid)
        || !rules.iter().any(|r| r.egress_guid == bridge.adapter_guid)
    {
        return Err(invalid(
            "WireGuardNT packet bridge needs forwarding scopes in both directions",
        ));
    }
    validate_bridge_defaults(&bridge.adapter_guid, rules)
}

fn bridge_adapter(
    bridge: &Bridge,
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<Uuid> {
    let adapter = guid(&bridge.adapter_guid)?;
    if bridge.device_name.trim().is_empty()
        || bridge.device_name.contains('\0')
        || bridge.device_name.encode_utf16().count() >= 256
        || bridge.mtu < 1280
        || interfaces.iter().any(|i| {
            adapter == i.adapter_guid
                || adapter == i.underlay_guid
                || bridge.device_name.eq_ignore_ascii_case(&i.adapter_name)
        })
    {
        return Err(invalid(
            "invalid WireGuardNT packet bridge Wintun adapter or MTU",
        ));
    }
    Ok(adapter)
}

fn validate_bridge_defaults(bridge: &str, rules: &[Rule]) -> io::Result<()> {
    if rules.iter().any(|rule| {
        rule.ingress_guid == bridge && rule.source.prefix() == 0 && rule.destination.prefix() == 0
    }) {
        return Err(invalid(
            "Wintun default replies require a bounded native destination",
        ));
    }
    for outgoing in rules
        .iter()
        .filter(|rule| rule.egress_guid == bridge && rule.destination.prefix() == 0)
    {
        if !valid_reply(bridge, rules, outgoing) {
            return Err(invalid(
                "a Wintun default route requires a bounded native site and a reverse forwarding rule",
            ));
        }
    }
    Ok(())
}

fn valid_reply(bridge: &str, rules: &[Rule], outgoing: &Rule) -> bool {
    outgoing.source.prefix() != 0
        && rules.iter().any(|reply| {
            reply.ingress_guid == bridge
                && reply.egress_guid == outgoing.ingress_guid
                && reply.source == outgoing.destination
                && contains(reply.destination, outgoing.source)
        })
}

pub(super) fn validate_bridge_sources(
    rules: &[Rule],
    bridge: &str,
    sources: &[IpNetwork],
) -> io::Result<()> {
    if sources.is_empty()
        || sources
            .iter()
            .any(|source| !has_authority(rules, bridge, *source))
    {
        return Err(invalid(
            "WireGuardNT packet bridge TUN source_prefixes need forwarding authority and a return route",
        ));
    }
    if rules.iter().any(|rule| {
        rule.egress_guid == bridge
            && rule.destination.prefix() == 0
            && !sources.iter().any(|source| contains(rule.source, *source))
    }) {
        return Err(invalid(
            "each Wintun default route requires corresponding TUN source_prefixes",
        ));
    }
    Ok(())
}

fn has_authority(rules: &[Rule], bridge: &str, source: IpNetwork) -> bool {
    rules
        .iter()
        .any(|rule| rule.egress_guid == bridge && contains(rule.source, source))
        && rules
            .iter()
            .any(|rule| rule.ingress_guid == bridge && contains(rule.destination, source))
}

pub(super) fn canonical_forwarding(rules: &mut [Rule]) -> io::Result<()> {
    for rule in rules.iter_mut() {
        rule.ingress_guid = guid(&rule.ingress_guid)?.to_string();
        rule.egress_guid = guid(&rule.egress_guid)?.to_string();
    }
    rules.sort_by(|a, b| {
        (&a.ingress_guid, a.source, &a.egress_guid, a.destination).cmp(&(
            &b.ingress_guid,
            b.source,
            &b.egress_guid,
            b.destination,
        ))
    });
    Ok(())
}

pub(super) fn validate_forwarding(
    rules: &[Rule],
    interfaces: &[WindowsWireguardInterfacePlan],
    bridge: Option<&str>,
) -> io::Result<()> {
    if rules.len() > 256 {
        return Err(invalid("too many WireGuardNT forwarding rules"));
    }
    for (index, rule) in rules.iter().enumerate() {
        let ingress = guid(&rule.ingress_guid)?;
        let egress = guid(&rule.egress_guid)?;
        check_destination(rule, &rules[..index])?;
        check_server(interfaces, ingress, egress)?;
        check_forward_ingress(rule, ingress, interfaces)?;
        check_forward_egress(rule, egress, interfaces, bridge)?;
    }
    Ok(())
}

fn check_destination(rule: &Rule, previous: &[Rule]) -> io::Result<()> {
    if !canonical(rule.source)
        || !canonical(rule.destination)
        || rule.source.is_ipv4() != rule.destination.is_ipv4()
        || previous.contains(rule)
    {
        return Err(invalid("invalid or duplicate WireGuardNT forwarding rule"));
    }
    if previous
        .iter()
        .any(|r| r.destination == rule.destination && r.egress_guid != rule.egress_guid)
    {
        return Err(invalid("ambiguous site destination ownership"));
    }
    Ok(())
}
fn check_server(
    interfaces: &[WindowsWireguardInterfacePlan],
    ingress: Uuid,
    egress: Uuid,
) -> io::Result<()> {
    if !interfaces.iter().any(|i| {
        i.role == WindowsWireguardRole::Server
            && (i.adapter_guid == ingress || i.adapter_guid == egress)
    }) {
        return Err(invalid(
            "forwarding rule needs a server WireGuardNT interface",
        ));
    }
    Ok(())
}

fn check_forward_ingress(
    rule: &Rule,
    ingress: Uuid,
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    if let Some(i) = interfaces.iter().find(|i| i.adapter_guid == ingress)
        && !i
            .peers
            .iter()
            .flat_map(|p| &p.allowed_ips)
            .any(|p| p.prefix() <= rule.source.prefix() && p.contains(rule.source.network()))
    {
        return Err(invalid(
            "forwarding source is outside the tunnel peer scope",
        ));
    }
    Ok(())
}
fn check_forward_egress(
    rule: &Rule,
    egress: Uuid,
    interfaces: &[WindowsWireguardInterfacePlan],
    bridge: Option<&str>,
) -> io::Result<()> {
    check_owner(rule, egress, interfaces)?;
    if let Some(i) = interfaces.iter().find(|i| i.adapter_guid == egress) {
        if !i.routes.iter().any(|p| contains(*p, rule.destination)) {
            return Err(invalid(
                "forwarding destination is outside the tunnel route scope",
            ));
        }
    } else if rule.destination.prefix() == 0 && bridge != Some(rule.egress_guid.as_str()) {
        return Err(invalid(
            "a physical forwarding egress cannot own a default route",
        ));
    }
    Ok(())
}

fn check_owner(
    rule: &Rule,
    egress: Uuid,
    interfaces: &[WindowsWireguardInterfacePlan],
) -> io::Result<()> {
    if interfaces
        .iter()
        .any(|i| i.adapter_guid != egress && i.routes.contains(&rule.destination))
    {
        return Err(invalid(
            "forwarding rule conflicts with authoritative destination ownership",
        ));
    }
    Ok(())
}
