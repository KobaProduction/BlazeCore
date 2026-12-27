use super::*;
use crate::config::TunConfig;
use rtnetlink::packet_route::{
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteNextHop, RoutePreference, RouteVia},
    rule::{RuleAttribute, RuleFlags, RuleMessage},
};

fn validate(config: TunConfig) -> io::Result<Option<Spec>> {
    Spec::from_configs(&[crate::config::Config::TunServer(config)])
}
pub(super) fn dual_stack() {
    let base = configuration(false);
    assert!(validate(base.clone()).is_ok());
    reject_manual_fields(&base);
    let mut config = base.clone();
    config.addresses.pop();
    assert!(validate(config.clone()).is_err());
    config.route_address = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(validate(config).is_ok());
    reject_bootstrap(&base);
    check_dns(&base);
    assert!(
        Spec::from_configs(&[
            crate::config::Config::TunServer(base.clone()),
            crate::config::Config::TunServer(base)
        ])
        .is_err()
    );
}
fn reject_manual_fields(base: &TunConfig) {
    for field in [
        "device_fd",
        "address",
        "netmask",
        "destination",
        "packet_information",
    ] {
        let mut config = serde_json::to_value(base).unwrap();
        config[field] = match field {
            "device_fd" => json!(42),
            "packet_information" => json!(true),
            _ => json!("10.233.0.1"),
        };
        assert!(
            validate(serde_json::from_value(config).unwrap()).is_err(),
            "{field}"
        );
    }
}
fn reject_bootstrap(base: &TunConfig) {
    for endpoint in [
        "127.0.0.53:53",
        "[::1]:53",
        "10.233.0.2:53",
        "0.0.0.0:53",
        "192.0.2.53:0",
    ] {
        let mut config = base.clone();
        config.bootstrap_dns = vec![endpoint.parse().unwrap()];
        assert!(validate(config).is_err(), "{endpoint}");
    }
}
fn check_dns(base: &TunConfig) {
    let mut config = base.clone();
    config.auto_dns = Some(true);
    assert!(validate(config.clone()).is_err());
    config.dns_hijack = Some(true);
    let spec = validate(config).unwrap().unwrap();
    assert_eq!(
        spec.dns_addresses().unwrap(),
        vec![
            "10.233.0.2".parse::<std::net::IpAddr>().unwrap(),
            "fd73::2".parse().unwrap()
        ]
    );
    assert_eq!(
        serde_json::from_slice::<Spec>(&serde_json::to_vec(&spec).unwrap()).unwrap(),
        spec
    );
}
pub(super) fn address_families() {
    let length_error = "managed TUN requires one address per configured IP family";
    let family_error = "managed TUN permits at most one address per IP family";
    for (addresses, expected_error) in [
        (vec![], Some(length_error)),
        (vec!["10.233.0.1/30"], None),
        (vec!["fd73::1/126"], None),
        (vec!["10.233.0.1/30", "10.234.0.1/30"], Some(family_error)),
        (vec!["fd73::1/126", "fd74::1/126"], Some(family_error)),
        (vec!["10.233.0.1/30", "fd73::1/126"], None),
        (vec!["fd73::1/126", "10.233.0.1/30"], None),
        (
            vec!["10.233.0.1/30", "10.234.0.1/30", "fd73::1/126"],
            Some(length_error),
        ),
        (vec!["127.0.0.1/8", "10.233.0.1/30"], Some(family_error)),
    ] {
        check_addresses(&addresses, expected_error);
    }
}
fn check_addresses(addresses: &[&str], expected_error: Option<&str>) {
    let mut config = configuration(false);
    config.addresses = addresses
        .iter()
        .map(|address| address.parse().unwrap())
        .collect();
    config.route_address = config.addresses.clone();
    let result = Spec::from_configs(&[crate::config::Config::TunServer(config)]);
    assert_eq!(
        result.err().map(|error| (error.kind(), error.to_string())),
        expected_error.map(|message| (io::ErrorKind::InvalidInput, message.to_owned())),
        "{addresses:?}",
    );
}
pub(super) const TABLE: nft::Table<'static> = nft::Table {
    name: "blazecore_test",
    owner: "token",
};
pub(super) fn redirect_families() {
    for ports in [[Some(12345), None], [None, Some(12346)], [None, None]] {
        let policy = nft::install(&spec(true), TABLE, &[], ports, true);
        let rules: Vec<_> = policy["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|command| command["add"].get("rule"))
            .collect();
        check_redirects(&rules, ports);
    }
}
fn check_redirects(rules: &[&serde_json::Value], ports: [Option<u16>; 2]) {
    let redirected: Vec<_> = rules
        .iter()
        .filter(|rule| rule["chain"] == "redirect")
        .collect();
    assert_eq!(redirected.len(), ports.iter().flatten().count());
    check_family(rules, &redirected, ports);
    assert_eq!(
        rules.iter().filter(|rule| rule["chain"] == "guard").count(),
        2 * redirected.len(),
    );
    assert!(rules.iter().any(|rule| rule["comment"] == "token:mark"));
}
fn check_family(
    rules: &[&serde_json::Value],
    redirected: &[&&serde_json::Value],
    ports: [Option<u16>; 2],
) {
    for (family, port) in ["ip", "ip6"].into_iter().zip(ports) {
        let has_redirect = redirected
            .iter()
            .flat_map(|rule| rule["expr"].as_array().unwrap())
            .any(|expr| expr["match"]["left"]["rt"]["family"] == family);
        assert_eq!(has_redirect, port.is_some());
        assert!(rules.iter().any(|rule| {
            rule["comment"] == "token:selected-address"
                && rule["expr"][0]["match"]["left"]["payload"]["protocol"] == family
        }));
    }
}
pub(super) fn checked_nft_bytes(batch: serde_json::Value) -> Vec<u8> {
    let bytes = command::encode_nft(batch.clone()).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        batch
    );
    let typed: nftables::schema::Nftables<'_> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_value(typed).unwrap(), batch);
    bytes
}
pub(super) fn batches() {
    let on_link = [
        "192.0.2.0/24".parse().unwrap(),
        "2001:db8::/64".parse().unwrap(),
    ];
    for enabled in [false, true] {
        let mut spec = spec(true);
        spec.auto_dns = enabled;
        spec.dns_hijack = enabled;
        spec.icmp = enabled;
        check_batches(&spec, &on_link);
    }
    for networks in [&[][..], &on_link[..1], &on_link[1..], &on_link[..]] {
        checked_nft_bytes(nft::update_onlink("blazecore_test", networks));
    }
    checked_nft_bytes(nft::remove("blazecore_test"));
}
fn check_batches(spec: &Spec, on_link: &[ipnetwork::IpNetwork]) {
    for active in [false, true] {
        for ports in [
            [None, None],
            [Some(12345), None],
            [None, Some(12346)],
            [Some(12345), Some(12346)],
        ] {
            let policy = nft::install(spec, TABLE, on_link, ports, active);
            checked_nft_bytes(policy.clone());
            checked_nft_bytes(nft::replace("blazecore_test", policy));
        }
    }
}
pub(super) fn bypass() {
    let spec = spec(false);
    for ipv6 in [false, true] {
        let expected = routes::rule(&spec, ipv6);
        assert_ne!(
            spec.linux.bypass_mark & spec.linux.mark_mask,
            spec.linux.capture_mark
        );
        assert_ne!(
            (spec.linux.bypass_mark | spec.linux.capture_mark) & spec.linux.mark_mask,
            spec.linux.capture_mark
        );
        check_rule_dump(expected);
    }
}
fn check_rule_dump(expected: RuleMessage) {
    let mut actual = expected.clone();
    actual.attributes.reverse();
    actual
        .attributes
        .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
    assert!(routes::same_rule(&actual, &expected));
    actual
        .attributes
        .push(RuleAttribute::Oifname("foreign".into()));
    assert!(!routes::same_rule(&actual, &expected));
}
pub(super) fn fallback_rule() {
    let spec = spec(false);
    for ipv6 in [false, true] {
        let expected = routes::fallback_rule(&spec, ipv6);
        check_fallback_attributes(&expected);
        assert!(!routes::same_rule(&expected, &routes::rule(&spec, ipv6)));
        let mut actual = expected.clone();
        actual.header.table = 252;
        actual
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert!(routes::same_rule(&actual, &expected));
        actual.attributes.push(RuleAttribute::FwMark(7));
        assert!(!routes::same_rule(&actual, &expected));
    }
}
fn check_fallback_attributes(expected: &RuleMessage) {
    for attribute in [
        RuleAttribute::Priority(32768),
        RuleAttribute::Iifname("lo".into()),
        RuleAttribute::FwMask(u32::MAX),
    ] {
        assert!(expected.attributes.contains(&attribute), "{attribute:?}");
    }
    assert!(
        !expected
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RuleAttribute::FwMark(_)))
    );
}
pub(super) fn mask_reservation() {
    let spec = spec(false);
    for ipv6 in [false, true] {
        for flags in [RuleFlags::empty(), RuleFlags::Invert] {
            for mark in [0, 1, spec.linux.capture_mark, spec.linux.bypass_mark] {
                check_masks(&spec, ipv6, flags, mark);
            }
        }
        let mut rule = routes::rule(&spec, ipv6);
        rule.attributes.clear();
        assert!(routes::check_mark_reservation(&rule, &spec).is_ok());
    }
}
fn check_masks(spec: &Spec, ipv6: bool, flags: RuleFlags, mark: u32) {
    for (mask, conflicts) in [
        (None, mark != 0),
        (Some(0), false),
        (Some(0xff), false),
        (Some(spec.linux.capture_mark), true),
        (Some(spec.linux.bypass_mark), true),
        (Some(spec.linux.mark_mask), true),
    ] {
        check_mark(routes::rule(spec, ipv6), spec, flags, mark, mask, conflicts);
    }
}
fn check_mark(
    mut rule: RuleMessage,
    spec: &Spec,
    flags: RuleFlags,
    mark: u32,
    mask: Option<u32>,
    conflicts: bool,
) {
    rule.header.flags = flags;
    rule.attributes = vec![RuleAttribute::FwMark(mark)];
    if let Some(mask) = mask {
        rule.attributes.push(RuleAttribute::FwMask(mask));
    }
    assert_eq!(
        routes::check_mark_reservation(&rule, spec).is_err(),
        conflicts
    );
    if mark == 0 {
        rule.attributes
            .retain(|attribute| !matches!(attribute, RuleAttribute::FwMark(_)));
        assert_eq!(
            routes::check_mark_reservation(&rule, spec).is_err(),
            conflicts
        );
    }
}
pub(super) fn default_routes() {
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            let expected = routes::default_route(&spec(redirect), 42, ipv6);
            check_route(&expected, ipv6);
        }
    }
}
fn check_route(expected: &RouteMessage, ipv6: bool) {
    let mut actual = expected.clone();
    actual.header.table = 0;
    actual.attributes.reverse();
    if ipv6 {
        actual.attributes.extend([
            RouteAttribute::Priority(1024),
            RouteAttribute::Preference(RoutePreference::Medium),
        ]);
    }
    assert!(routes::same_route(&actual, expected));
    let mut changed = actual.clone();
    changed.header.source_prefix_length = 64;
    assert!(!routes::same_route(&changed, expected));
    let mut changed = actual.clone();
    changed.header.tos = 16;
    assert!(!routes::same_route(&changed, expected));
    check_attributes(&actual, expected, ipv6);
}
fn check_attributes(actual: &RouteMessage, expected: &RouteMessage, ipv6: bool) {
    let address = if ipv6 {
        RouteAddress::Inet6("fd00:1::1".parse().unwrap())
    } else {
        RouteAddress::Inet("192.0.2.1".parse().unwrap())
    };
    for attribute in [
        RouteAttribute::Source(address.clone()),
        RouteAttribute::PrefSource(address),
        RouteAttribute::Priority(99),
        RouteAttribute::Iif(7),
        RouteAttribute::Expires(1),
    ] {
        let mut changed = actual.clone();
        changed.attributes.push(attribute);
        assert!(!routes::same_route(&changed, expected));
    }
}
pub(super) fn gateways() {
    let peer4 = "10.233.0.2".parse().unwrap();
    let peer6 = "fd73::2".parse().unwrap();
    check_next_hops(peer4, peer6);
    check_foreign_gateway();
    let mut config = configuration(true);
    config.addresses = vec![
        "10.233.0.1/32".parse().unwrap(),
        "fd73::1/128".parse().unwrap(),
    ];
    assert!(Spec::from_configs(&[crate::config::Config::TunServer(config)]).is_err());
    let peers: Vec<_> = configuration(true).virtual_dns_addresses().collect();
    assert_eq!(
        peers,
        vec![std::net::IpAddr::V4(peer4), std::net::IpAddr::V6(peer6)]
    );
}
fn check_next_hops(peer4: std::net::Ipv4Addr, peer6: std::net::Ipv6Addr) {
    let mut hop = RouteNextHop::default();
    hop.attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(peer4)));
    for attribute in [
        RouteAttribute::Gateway(RouteAddress::Inet(peer4)),
        RouteAttribute::Gateway(RouteAddress::Inet6(peer6)),
        RouteAttribute::Via(RouteVia::Inet(peer4)),
        RouteAttribute::Via(RouteVia::Inet6(peer6)),
        RouteAttribute::MultiPath(vec![hop]),
        RouteAttribute::NhId(42),
    ] {
        let mut route = RouteMessage::default();
        route.header.table = 254;
        route.attributes.push(attribute);
        assert!(routes::check_redirect_gateways(&[route.clone()], &spec(true)).is_err());
        assert!(routes::check_redirect_gateways(&[route], &spec(false)).is_ok());
    }
}
fn check_foreign_gateway() {
    let mut route = RouteMessage::default();
    route.header.table = 254;
    route
        .attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(
            "192.0.2.2".parse().unwrap(),
        )));
    assert!(routes::check_redirect_gateways(&[route], &spec(true)).is_ok());
}
