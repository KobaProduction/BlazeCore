use super::*;
pub(in crate::desktop::linux) async fn configure(
    handle: &Handle,
    spec: &Spec,
    index: u32,
    alias: &str,
) -> io::Result<()> {
    enable_ipv6(spec)?;
    request(
        handle
            .link()
            .set(
                LinkUnspec::new_with_index(index)
                    .alias(alias)
                    .mtu(u32::from(spec.mtu))
                    .up()
                    .build(),
            )
            .execute(),
    )
    .await?;
    add_addresses(handle, spec, index).await?;
    add_routes(handle, spec, index).await
}
fn enable_ipv6(spec: &Spec) -> io::Result<()> {
    if spec.addresses.iter().any(IpNetwork::is_ipv6) {
        let path = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", spec.name);
        let context = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!(
                    "failed to enable IPv6 on managed TUN {}: {error}",
                    spec.name
                ),
            )
        };
        if std::fs::read_to_string(&path).map_err(context)?.trim() != "0" {
            std::fs::write(&path, "0").map_err(context)?;
        }
    }
    Ok(())
}
async fn add_addresses(handle: &Handle, spec: &Spec, index: u32) -> io::Result<()> {
    for network in &spec.addresses {
        let mut add = handle.address().add(index, network.ip(), network.prefix());
        if network.is_ipv6() {
            add.message_mut()
                .header
                .flags
                .insert(AddressHeaderFlags::Nodad);
            add.message_mut()
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
        }
        request(add.execute()).await?;
    }
    configure_reverse_path_filter(spec)
}
fn configure_reverse_path_filter(spec: &Spec) -> io::Result<()> {
    if spec.addresses.iter().any(IpNetwork::is_ipv4) {
        std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", spec.name),
            "2",
        )?;
    }
    Ok(())
}
async fn add_routes(handle: &Handle, spec: &Spec, index: u32) -> io::Result<()> {
    for ipv6 in families(spec) {
        request(
            handle
                .route()
                .add(default_route(spec, index, ipv6))
                .execute(),
        )
        .await?;
        for rule in configured_rules(spec, ipv6) {
            let mut add = handle.rule().add();
            *add.message_mut() = rule;
            request(add.execute()).await?;
        }
    }
    Ok(())
}
pub(in crate::desktop::linux) async fn check(
    handle: &Handle,
    spec: &Spec,
    index: u32,
    alias: &str,
) -> io::Result<()> {
    if !link(handle, &spec.name).await?.is_some_and(|link| {
        owned_link(&link, index, &spec.name, alias)
            && link.header.flags.contains(LinkFlags::Up)
            && link
                .attributes
                .contains(&LinkAttribute::Mtu(u32::from(spec.mtu)))
    }) {
        return Err(io::Error::other(
            "managed TUN interface disappeared or changed ownership/state",
        ));
    }
    check_addresses(handle, spec, index).await?;
    for ipv6 in [false, true] {
        check_family(handle, spec, index, ipv6).await?;
    }
    Ok(())
}
async fn check_addresses(handle: &Handle, spec: &Spec, index: u32) -> io::Result<()> {
    let addresses = request(
        handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute()
            .try_collect::<Vec<_>>(),
    )
    .await?;
    for network in &spec.addresses {
        if !addresses
            .iter()
            .any(|address| matches_address(address, network))
        {
            return Err(io::Error::other("managed TUN address disappeared"));
        }
    }
    Ok(())
}
fn matches_address(
    address: &rtnetlink::packet_route::address::AddressMessage,
    network: &IpNetwork,
) -> bool {
    address.header.prefix_len == network.prefix()
        && address.attributes.iter().any(|attribute| {
            matches!(attribute,
                AddressAttribute::Address(ip) | AddressAttribute::Local(ip) if *ip == network.ip())
        })
}
async fn check_family(handle: &Handle, spec: &Spec, index: u32, ipv6: bool) -> io::Result<()> {
    let configured = families(spec).any(|family| family == ipv6);
    let rules = rules(handle, ipv6).await?;
    let expected_rules = configured_rules(spec, ipv6);
    validate_rules(&rules, &expected_rules, spec, configured)?;
    if !configured {
        return Ok(());
    }
    check_reservations(&rules, &expected_rules, spec)?;
    let routes = dump(handle, ipv6).await?;
    check_redirect_gateways(&routes, spec)?;
    verify_table(&routes, spec, index, ipv6)
}
fn verify_table(routes: &[RouteMessage], spec: &Spec, index: u32, ipv6: bool) -> io::Result<()> {
    let owned: Vec<_> = routes
        .iter()
        .filter(|route| table(route) == spec.linux.table)
        .collect();
    let expected = default_route(spec, index, ipv6);
    if owned.len() != 1 || !same_route(owned[0], &expected) {
        return Err(io::Error::other(
            "managed TUN routing table disappeared or changed",
        ));
    }
    Ok(())
}
fn validate_rules(
    rules: &[RuleMessage],
    expected_rules: &[RuleMessage],
    spec: &Spec,
    configured: bool,
) -> io::Result<()> {
    for actual in rules {
        if configured {
            check_precedence(actual, spec)?;
        }
        if !configured
            || !expected_rules
                .iter()
                .any(|expected| same_rule(actual, expected))
        {
            check_mark_reservation(actual, spec)?;
        }
    }
    Ok(())
}
fn check_reservations(
    rules: &[RuleMessage],
    expected_rules: &[RuleMessage],
    spec: &Spec,
) -> io::Result<()> {
    let reserved: Vec<_> = rules
        .iter()
        .filter(|rule| references_reservation(rule, spec))
        .collect();
    if reserved.len() != expected_rules.len()
        || expected_rules.iter().any(|expected| {
            reserved
                .iter()
                .filter(|actual| same_rule(actual, expected))
                .count()
                != 1
        })
    {
        return Err(io::Error::other(
            "managed TUN policy rules are missing, changed, or conflicting",
        ));
    }
    Ok(())
}
