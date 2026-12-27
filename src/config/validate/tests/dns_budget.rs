use super::*;

fn dns_expansion_fixture() -> HashMap<String, DnsConfigGroup> {
    serde_json::from_value(serde_json::json!({
        "first": {
            "dns_group": "first",
            "hosts": {"overridden.test": "192.0.2.1", "inherited.test": "192.0.2.2"},
            "dns_servers": "udp://192.0.2.53:53"
        },
        "second": {
            "dns_group": "second",
            "hosts": {"inherited.test": "192.0.2.3"},
            "dns_servers": "udp://192.0.2.54:53"
        },
        "combined": {
            "dns_group": "combined",
            "hosts": {"overridden.test": "192.0.2.4"},
            "dns_servers": ["first", "udp://192.0.2.55:53", "second", "first"]
        }
    }))
    .unwrap()
}

#[test]
fn dns_expansion_budget_preserves_reference_order_and_host_precedence() {
    let budget = DnsExpansionCost {
        // Groups, upstream occurrences and candidate host entries are charged.
        entries: 18,
        ..DnsExpansionCost::LIMIT
    };
    let groups = expand_dns_groups_with_budget(dns_expansion_fixture(), budget).unwrap();
    let combined = &groups["combined"];
    check_order(combined);
    check_hosts(combined);
    let smaller = DnsExpansionCost {
        entries: budget.entries - 1,
        ..budget
    };
    let error = expand_dns_groups_with_budget(dns_expansion_fixture(), smaller)
        .err()
        .expect("aggregate count must reject");
    assert!(
        error.to_string().contains("exceeds 65536 entries"),
        "{error}"
    );
}

fn check_order(combined: &ComposedDnsGroup) {
    assert_eq!(
        combined
            .specs
            .iter()
            .map(DnsServerSpec::url)
            .collect::<Vec<_>>(),
        [
            "udp://192.0.2.53:53",
            "udp://192.0.2.55:53",
            "udp://192.0.2.54:53",
            "udp://192.0.2.53:53"
        ]
    );
}
fn check_hosts(combined: &ComposedDnsGroup) {
    for (name, expected) in [
        ("overridden.test", "192.0.2.4"),
        ("inherited.test", "192.0.2.2"),
    ] {
        assert_eq!(
            combined.hosts.lookup(name).unwrap(),
            [expected.parse::<std::net::IpAddr>().unwrap()]
        );
    }
}

fn nested_server() -> DnsServerSpec {
    serde_json::from_value(serde_json::json!({
        "url": "udp://192.0.2.53:53",
        "client_chain": {
            "address": "127.0.0.1:1080",
            "protocol": {"type": "socks", "username": "name", "password": "payload".repeat(16)}
        }
    }))
    .unwrap()
}

fn inherited_groups() -> (HashMap<String, DnsConfigGroup>, usize) {
    let mut groups = dns_expansion_fixture();
    let nested = nested_server();
    let cost = DnsExpansionCost::upstream(&nested).unwrap();
    groups.get_mut("first").unwrap().dns_servers = crate::option_util::NoneOrSome::One(nested);
    let mut combined = groups.remove("combined").unwrap();
    combined.hosts = Default::default();
    combined.dns_servers = crate::option_util::NoneOrSome::Some(vec![
        DnsServerSpec::Simple("first".into()),
        DnsServerSpec::Simple("first".into()),
    ]);
    let mut first = groups.remove("first").unwrap();
    first.hosts = Default::default();
    let bytes = first.dns_group.len() + combined.dns_group.len() + 3 * cost.bytes;
    let groups = HashMap::from([("first".into(), first), ("combined".into(), combined)]);
    (groups, bytes)
}
#[test]
fn dns_expansion_recharges_nested_upstream_payloads_for_each_inherited_copy() {
    let (groups, bytes) = inherited_groups();
    let budget = DnsExpansionCost {
        bytes,
        ..DnsExpansionCost::LIMIT
    };
    assert!(expand_dns_groups_with_budget(groups.clone(), budget).is_ok());
    let error = expand_dns_groups_with_budget(
        groups,
        DnsExpansionCost {
            bytes: bytes - 1,
            ..budget
        },
    )
    .err()
    .expect("aggregate byte budget must reject");
    assert!(error.to_string().contains("exceeds 64 MiB"), "{error}");
}

#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn carrier() -> Fixture {
    let mut source = crate::wireguard::test_support::client(51820)["client_chains"][0].clone();
    source["protocol"]["peer_client_chain"] = serde_json::json!([{
        "address": "192.0.2.2:443",
        "protocol": blazecore_test_support::test_fixture::vless_protocol()
    }]);
    let client = crate::config::test_support::client(serde_json::from_value(source).unwrap());
    let clients = compiler::Groups::from_ready_client("wg", client);
    Fixture {
        clients,
        ..Default::default()
    }
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn inherited_dns() -> HashMap<String, ComposedDnsGroup> {
    expand_dns_groups_composition(
        serde_json::from_value(serde_json::json!({
            "first": {
                "dns_group": "first",
                "dns_servers": {"url": "https://192.0.2.53/dns-query", "client_chain": "wg"}
            },
            "inherited": {"dns_group": "inherited", "dns_servers": "first"}
        }))
        .unwrap(),
    )
    .unwrap()
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn dns_client_budget_charges_group_carriers_before_fork_across_upstreams() {
    let fixture = carrier();
    let dns = inherited_dns();
    compiler::CLONED_NODES.set(0);
    let mut remaining = 3;
    let mut expand = |specs: &[DnsServerSpec]| {
        expand_dns_specs(specs, &fixture.bindings(), &HashSet::new(), &mut remaining)
    };
    let first = expand(&dns["first"].specs).unwrap();
    assert_eq!(first[0].client_chains.len(), 1);
    assert_eq!(compiler::CLONED_NODES.get(), 2);
    let error = expand(&dns["inherited"].specs).expect_err("second use would need two more nodes");
    assert!(
        error.to_string().contains("combined DNS client chains"),
        "{error}"
    );
    assert_eq!(compiler::CLONED_NODES.get(), 2);
    assert_eq!(remaining, 1);
}
