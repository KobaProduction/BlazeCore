use super::*;

#[test]
fn competing_host_route_is_rejected_even_with_different_metrics() {
    let endpoint = "192.0.2.2".parse().unwrap();
    let expected = host_route(endpoint);
    let competing = MIB_IPFORWARD_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: 9 },
        Metric: 10,
        ..expected
    };
    assert!(validate_outer_route(&[expected], endpoint, 7).is_ok());
    let gateway = MIB_IPFORWARD_ROW2 {
        NextHop: crate::tun::sockaddr("192.0.2.1".parse().unwrap()),
        ..expected
    };
    assert!(validate_outer_route(&[gateway], endpoint, 7).is_ok());
    assert!(validate_outer_route(&[expected, competing], endpoint, 7).is_err());
    assert!(validate_outer_route(&[competing], endpoint, 7).is_err());
}

#[test]
fn only_local_broadcast_routes_derived_from_configured_subnets_are_ignored() {
    let local = MIB_IPFORWARD_ROW2 {
        Protocol: MIB_IPPROTO_LOCAL,
        ..Default::default()
    };
    let routes = ["198.18.171.0/24".parse().unwrap()];
    let related = "198.18.171.255/32".parse().unwrap();
    let unrelated = "198.18.172.255/32".parse().unwrap();
    assert!(local_route(&local, related, &[], &routes, &[]));
    assert!(!local_route(&local, unrelated, &[], &routes, &[]));
    assert!(!local_route(
        &MIB_IPFORWARD_ROW2::default(),
        related,
        &[],
        &routes,
        &[],
    ));
}

#[test]
fn only_automatic_ipv4_link_local_addresses_and_their_local_routes_are_ignored() {
    let address = "169.254.23.138/16".parse().unwrap();
    let locally_assigned = MIB_UNICASTIPADDRESS_ROW {
        PrefixOrigin: IpPrefixOriginWellKnown,
        ..Default::default()
    };
    assert!(is_automatic_ipv4_link_local(address, &locally_assigned));
    assert!(!is_automatic_ipv4_link_local(
        address,
        &MIB_UNICASTIPADDRESS_ROW::default()
    ));
    let local = MIB_IPFORWARD_ROW2 {
        Protocol: MIB_IPPROTO_LOCAL,
        ..Default::default()
    };
    for route in ["169.254.0.0/16", "169.254.23.138/32", "169.254.255.255/32"] {
        let route = route.parse().unwrap();
        assert!(local_route(&local, route, &[], &[], &[address]));
        assert!(!local_route(&local, route, &[], &[], &[]));
    }
}

#[test]
fn forwarding_route_must_cover_the_site_on_its_configured_interface() {
    for (site, route) in [
        ("192.0.2.0/25", "192.0.2.0/24"),
        ("2001:db8:20::/64", "2001:db8:20::/56"),
    ] {
        let site: IpNetwork = site.parse().unwrap();
        let route: IpNetwork = route.parse().unwrap();
        let expected = forwarding_route(route);
        let foreign = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 9 },
            ..expected
        };
        let expired = MIB_IPFORWARD_ROW2 {
            ValidLifetime: 0,
            ..expected
        };

        assert!(verify_forwarding_route(&[expected, foreign], site, 7).is_ok());
        assert!(verify_forwarding_route(&[foreign, expired], site, 7).is_err());
    }
}
fn host_route(endpoint: IpAddr) -> MIB_IPFORWARD_ROW2 {
    let mut expected = MIB_IPFORWARD_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: 7 },
        NextHop: crate::tun::sockaddr(Ipv4Addr::UNSPECIFIED.into()),
        ValidLifetime: u32::MAX,
        ..Default::default()
    };
    expected.DestinationPrefix.Prefix = crate::tun::sockaddr(endpoint);
    expected.DestinationPrefix.PrefixLength = 32;
    expected
}
fn forwarding_route(route: IpNetwork) -> MIB_IPFORWARD_ROW2 {
    let mut expected = MIB_IPFORWARD_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: 7 },
        ValidLifetime: u32::MAX,
        ..Default::default()
    };
    expected.DestinationPrefix.Prefix = crate::tun::sockaddr(route.network());
    expected.DestinationPrefix.PrefixLength = route.prefix();
    expected
}
