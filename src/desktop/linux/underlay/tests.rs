use super::*;

#[test]
fn route_addresses_use_the_first_supported_attribute_of_each_kind() {
    for (source, gateway, via) in [
        (
            "192.0.2.1",
            "192.0.2.2",
            RouteVia::Inet("192.0.2.3".parse().unwrap()),
        ),
        (
            "2001:db8::1",
            "2001:db8::2",
            RouteVia::Inet6("2001:db8::3".parse().unwrap()),
        ),
    ] {
        check_first(source, gateway, via);
    }
}
fn check_first(source: &str, gateway: &str, via: RouteVia) {
    let source: IpAddr = source.parse().unwrap();
    let gateway: IpAddr = gateway.parse().unwrap();
    let via_ip = via_ip(&via);
    let mut route = RouteMessage::default();
    assert_eq!(preferred_source(&route), None);
    assert_eq!(route_gateway(&route.attributes), None);
    route.attributes = vec![
        RouteAttribute::PrefSource(RouteAddress::Other(vec![])),
        RouteAttribute::Gateway(RouteAddress::Other(vec![])),
        RouteAttribute::PrefSource(source.into()),
        RouteAttribute::Gateway(gateway.into()),
        RouteAttribute::Via(via),
        RouteAttribute::PrefSource(gateway.into()),
    ];
    assert_eq!(preferred_source(&route), Some(source));
    assert_eq!(route_gateway(&route.attributes), Some(gateway));
    route.attributes.reverse();
    assert_eq!(preferred_source(&route), Some(gateway));
    assert_eq!(route_gateway(&route.attributes), Some(via_ip));
}
fn via_ip(via: &RouteVia) -> IpAddr {
    match via {
        RouteVia::Inet(ip) => IpAddr::V4(*ip),
        RouteVia::Inet6(ip) => IpAddr::V6(*ip),
        _ => unreachable!(),
    }
}
fn sample(ipv6: bool) -> Snapshot {
    let mut snapshot = Snapshot::default();
    let source: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }
        .parse()
        .unwrap();
    snapshot.0[usize::from(ipv6)] = Some(Path {
        index: 2,
        name: "native0".into(),
        gateway: Some(
            if ipv6 { "2001:db8::2" } else { "192.0.2.2" }
                .parse()
                .unwrap(),
        ),
        source: Some(source),
        preferred_source: None,
        nexthop: None,
        metric: 100,
        addresses: [source].into(),
    });
    snapshot
}

#[test]
fn identity_source_gateway_and_availability_changes_reset() {
    for ipv6 in [false, true] {
        let initial = sample(ipv6);
        let monitor = Monitor::default();
        monitor.initialize(initial.clone());
        assert!(!monitor.update(initial.clone()));
        for mutation in 0..4 {
            let mut changed = initial.clone();
            let path = changed.0[usize::from(ipv6)].as_mut().unwrap();
            mutate(path, mutation, ipv6);
            monitor.initialize(initial.clone());
            assert!(monitor.update(changed.clone()));
            assert!(!monitor.update(changed));
        }
        monitor.initialize(initial.clone());
        assert!(monitor.update(Snapshot::default()));
        assert!(!monitor.available());
        assert!(!monitor.update(Snapshot::default()));
        assert!(monitor.update(initial));
        assert!(monitor.available());
    }
}
fn mutate(path: &mut Path, mutation: usize, ipv6: bool) {
    match mutation {
        0 => path.index += 1,
        1 => path.name = "native1".into(),
        2 => {
            path.gateway = Some(
                if ipv6 { "2001:db8::3" } else { "192.0.2.3" }
                    .parse()
                    .unwrap(),
            )
        }
        _ => {
            path.source = Some(
                if ipv6 { "2001:db8::4" } else { "192.0.2.4" }
                    .parse()
                    .unwrap(),
            );
            path.addresses = [path.source.unwrap()].into();
        }
    }
}
#[test]
fn metadata_and_unused_addresses_do_not_reset_but_source_removal_does() {
    let monitor = Monitor::default();
    let initial = sample(false);
    monitor.initialize(initial.clone());
    let mut changed = initial;
    let path = changed.0[0].as_mut().unwrap();
    path.metric = 200;
    path.addresses.insert("192.0.2.4".parse().unwrap());
    assert!(!monitor.update(changed.clone()));
    changed.0[0]
        .as_mut()
        .unwrap()
        .addresses
        .remove(&"192.0.2.1".parse().unwrap());
    assert!(monitor.update(changed));
}

#[test]
fn privacy_rotation_keeps_old_flows_but_explicit_source_changes_reset() {
    let monitor = Monitor::default();
    let initial = sample(true);
    monitor.initialize(initial.clone());
    let mut rotated = initial.clone();
    let path = rotated.0[1].as_mut().unwrap();
    path.source = Some("2001:db8::9".parse().unwrap());
    path.addresses.insert(path.source.unwrap());
    assert!(!monitor.update(rotated.clone()));
    rotated.0[1]
        .as_mut()
        .unwrap()
        .addresses
        .remove(&"2001:db8::1".parse().unwrap());
    assert!(!monitor.update(rotated.clone()));
    rotated.0[1].as_mut().unwrap().preferred_source = Some("2001:db8::9".parse().unwrap());
    assert!(monitor.update(rotated));
}

#[test]
fn multipath_defaults_match_the_selected_hop_and_preserve_loss_events() {
    let initial = sample(false);
    let path = initial.0[0].as_ref().unwrap();
    let route = multipath(path.index);
    assert!(matches_path(&route, path.index, path.gateway, None));
    assert!(!matches_path(&route, 99, path.gateway, None));
    let monitor = Monitor::default();
    monitor.initialize(initial.clone());
    monitor.event(&RouteNetlinkMessage::DelRoute(route));
    assert!(monitor.update(initial));
}
fn multipath(index: u32) -> RouteMessage {
    use rtnetlink::packet_route::route::{RouteNextHop, RouteType};
    let mut route = RouteMessage::default();
    route.header.table = 254;
    route.header.kind = RouteType::Unicast;
    let mut hop = RouteNextHop::default();
    hop.interface_index = index;
    hop.attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(
            "192.0.2.2".parse().unwrap(),
        )));
    route.attributes = vec![
        RouteAttribute::MultiPath(vec![hop]),
        RouteAttribute::Priority(100),
    ];
    route
}
#[test]
fn short_outages_survive_event_coalescing_without_tracking_unrelated_links() {
    let monitor = Monitor::default();
    let initial = sample(false);
    monitor.initialize(initial.clone());
    let mut link = rtnetlink::packet_route::link::LinkMessage::default();
    link.header.index = 3;
    monitor.event(&RouteNetlinkMessage::DelLink(link.clone()));
    assert!(!monitor.update(initial.clone()));
    link.header.index = 2;
    monitor.event(&RouteNetlinkMessage::NewLink(link.clone()));
    link.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
    monitor.event(&RouteNetlinkMessage::NewLink(link));
    assert!(monitor.update(initial.clone()));
    assert!(!monitor.update(initial));
}

#[test]
fn unusable_addresses_and_lifetime_countdowns_are_ignored() {
    let mut address = AddressMessage::default();
    address.header.index = 2;
    address
        .attributes
        .push(AddressAttribute::Address("2001:db8::1".parse().unwrap()));
    assert_eq!(usable_addresses(&[address.clone()], 2, true).len(), 1);
    assert!(usable_addresses(&[address.clone()], 3, true).is_empty());
    address.header.flags = AddressHeaderFlags::Tentative;
    assert!(usable_addresses(&[address.clone()], 2, true).is_empty());
    address.header.flags = AddressHeaderFlags::empty();
    address
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Dadfailed));
    assert!(usable_addresses(&[address], 2, true).is_empty());
}

#[test]
fn local_address_takes_precedence_even_when_unusable() {
    let (local, mut address) = local_fixture();
    assert_eq!(
        usable_addresses(&[address.clone()], 2, false),
        [local].into()
    );
    assert!(usable_addresses(&[address.clone()], 2, true).is_empty());
    address.attributes.reverse();
    assert_eq!(
        usable_addresses(&[address.clone()], 2, false),
        [local].into()
    );
    for ip in ["0.0.0.0", "127.0.0.1", "::", "::1", "2001:db8::1"] {
        address.attributes[0] = AddressAttribute::Local(ip.parse().unwrap());
        assert!(
            usable_addresses(&[address.clone()], 2, false).is_empty(),
            "{ip}"
        );
    }
}
fn local_fixture() -> (IpAddr, AddressMessage) {
    let local = "192.0.2.1".parse().unwrap();
    let mut address = AddressMessage::default();
    address.header.index = 2;
    address.attributes = vec![
        AddressAttribute::Address("192.0.2.2".parse().unwrap()),
        AddressAttribute::Local(local),
    ];
    (local, address)
}
