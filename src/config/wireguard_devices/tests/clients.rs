use super::*;

#[test]
fn wireguard_backend_policy_checks_shared_endpoint_intent() {
    let mut second = client();
    second["protocol"]["backend"] = json!("auto");
    assert_eq!(
        validate(copies(second.clone()))
            .unwrap()
            .wireguard_endpoints
            .len(),
        1,
    );
    second["protocol"]["backend"] = json!("prefer_native");
    let error = validate(copies(second)).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "conflicting WireGuard client backend policies for a shared endpoint",
    );
}

fn normalized_copy() -> Value {
    let mut second = client();
    second["address"] = json!("VPN.EXAMPLE:51820");
    second["bind_interface"] = Value::Null;
    let config = &mut second["protocol"];
    config["mtu"] = json!(1408);
    config["persistent_keepalive"] = json!(0);
    config["allowed_ips"] = json!(["::/0", "0.0.0.0/0", "::/0"]);
    config["addresses"] = json!(["fd77:0::2/128", "10.77.0.2/32"]);
    config["pre_shared_key"] = json!(key(0));
    config["resource_limits"] = json!({"max_tcp_connections": 256, "tcp_memory_bytes": 33554432});
    use base64::Engine;
    let mut equivalent_key = [42; 32];
    equivalent_key[0] ^= 7;
    equivalent_key[31] ^= 128;
    config["private_key"] = json!(base64::engine::general_purpose::STANDARD.encode(equivalent_key));
    second
}

#[test]
fn copied_clients_share_after_defaults_and_normalization() {
    let second = normalized_copy();
    let mut validated = validate(copies(second)).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(validated.wireguard_endpoints[0].peers.len(), 1);
    let mut ids = Vec::new();
    validated
        .visit_clients(&mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol {
                ids.push(config.endpoint_id.clone());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|id| id == &ids[0]));
}

fn assert_conflict(field: &str, value: Value) {
    let mut second = client();
    second["protocol"][field] = value;
    let error = validate(copies(second)).err().unwrap().to_string();
    assert!(
        error.contains("conflicting WireGuard client settings"),
        "{field}: {error}"
    );
    assert!(!error.contains(&key(42)) && !error.contains(&key(99)));
}

#[test]
fn conflicting_copies_reject_every_device_setting_without_disclosing_keys() {
    for (field, value) in [
        ("mtu", json!(1280)),
        ("addresses", json!(["10.77.0.3/32"])),
        ("allowed_ips", json!(["192.0.2.0/24"])),
        ("persistent_keepalive", json!(25)),
        ("pre_shared_key", json!(key(99))),
        ("resource_limits", json!({"max_udp_sessions": 2})),
        #[cfg(feature = "amneziawg")]
        ("amnezia", json!({"version": "3.1", "h1": 101})),
        (
            "peer_client_chain",
            json!([{"protocol": {"type": "direct"}}]),
        ),
    ] {
        assert_conflict(field, value);
    }
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    assert_bind_conflict();
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
fn assert_bind_conflict() {
    let mut second = client();
    second["bind_interface"] = json!("lo");
    assert!(
        validate(copies(second))
            .err()
            .unwrap()
            .to_string()
            .contains("conflicting")
    );
}

fn check_carrier(first: &Value, chain: Value) {
    let mut second = client();
    second["protocol"]["peer_client_chain"] = chain.clone();
    let configs = json!([
        {"client_group": "one", "client_chains": [first]},
        {"client_group": "relay", "client_chains": [{"protocol": {"type": "direct"}}]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": ["one", second]}]}]},
    ]);
    let validated = validate(configs.clone()).unwrap_or_else(|error| panic!("{chain}: {error}"));
    assert_eq!(validated.wireguard_endpoints.len(), 1);

    let mut conflict = configs;
    conflict[2]["rules"][0]["client_chain"][0]["pool"][1]["protocol"]["peer_client_chain"] =
        json!([{"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}}]);
    assert_conflicting_route(conflict);
}

fn assert_conflicting_route(route: Value) {
    let error = validate(route).err().unwrap();
    assert!(error.to_string().contains("conflicting"));
}

#[test]
fn copied_clients_share_with_equivalent_carrier_socket_defaults() {
    let mut first = client();
    first["protocol"]["peer_client_chain"] = json!("direct");
    for chain in [
        json!("direct"),
        json!("relay"),
        json!([{"protocol": {"type": "direct"}}]),
        json!([{"protocol": {"type": "direct"}, "bind_interface": null}]),
        json!([{"protocol": {"type": "direct"}, "tcp_settings": {}}]),
        json!([{"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": true}}]),
        json!([{"pool": [{"protocol": {"type": "direct"}, "tcp_settings": {}}]}]),
    ] {
        check_carrier(&first, chain);
    }
}

#[test]
fn simplification_round_robin_carrier_names_do_not_affect_device_identity() {
    let mut first = client();
    first["protocol"]["peer_client_chain"] = json!("relay");
    let mut second = client();
    second["protocol"]["peer_client_chain"] = json!([{"pool":["direct", "direct"]}]);
    let configs = json!([
        {"client_group":"relay", "client_chains":[{"chain": ["direct"]}, {"chain": ["direct"]}]},
        {"address":"0.0.0.0:1080", "protocol":{"type":"socks"},
            "rules":[{"masks":"0.0.0.0/0", "action":"allow",
                "client_chain":[{"pool":[first, second]}]}]}
    ]);
    let validated = validate(configs.clone()).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    let mut different_weight = configs;
    different_weight[0]["client_chains"] =
        json!([{"chain":["direct"]}, {"chain":["direct"]}, {"chain":["direct"]}]);
    assert_conflicting_route(different_weight);
}

#[test]
fn copied_clients_share_local_addresses_with_different_prefix_lengths() {
    let mut second = client();
    second["protocol"]["addresses"] = json!(["10.77.0.2/24", "fd77::2/64"]);
    let validated = validate(copies(second)).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(
        validated.wireguard_endpoints[0].addresses,
        ["10.77.0.2/32", "fd77::2/128"]
    );
}

#[test]
fn different_client_identities_do_not_share() {
    for (pointer, value) in [
        ("/address", json!("other.example:51820")),
        ("/protocol/private_key", json!(key(44))),
        ("/protocol/public_key", json!(key(45))),
    ] {
        let mut second = client();
        *second.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            validate(copies(second)).unwrap().wireguard_endpoints.len(),
            2
        );
    }
}

fn scoped_endpoints() -> Value {
    let mut first = client();
    first["address"] = json!("[FE80:0:0::1%03]:51820");
    let mut second = first.clone();
    second["address"] = json!("[fe80::1%3]:51820");
    json!([
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": [first, second]}]}]},
    ])
}

#[test]
fn scoped_endpoints_share_by_address_and_numeric_scope() {
    let configs = scoped_endpoints();
    let validated = validate(configs.clone()).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(
        validated.wireguard_endpoints[0].peers[0]
            .endpoint
            .as_deref(),
        Some("[fe80::1%3]:51820")
    );
    let mut different_scope = configs;
    different_scope[0]["rules"][0]["client_chain"][0]["pool"][1]["address"] =
        json!("[fe80::1%4]:51820");
    assert_eq!(
        validate(different_scope).unwrap().wireguard_endpoints.len(),
        2
    );
}

#[test]
fn unused_groups_validate_without_starting_devices() {
    let configs = json!([{"client_group": "unused", "client_chains": [client()]}]);
    assert!(
        validate(configs.clone())
            .unwrap()
            .wireguard_endpoints
            .is_empty()
    );
    let mut invalid = configs;
    invalid[0]["client_chains"][0]["protocol"]["mtu"] = json!(9000);
    assert!(validate(invalid).is_err());
}

#[test]
fn selectors_share_wireguard_devices_without_activating_unused_nodes() {
    let mut configs = json!([
        {"clash_api_address":"127.0.0.1:9090","secret":"test"},
        {"client_group":"vpn","client_chains":[client()]},
        {"client_group":"outbound","type":"selector","client_chains":[{"chain": ["vpn"]},{"chain": ["direct"]}]},
        {"client_group":"another","type":"selector","client_chains":[{"chain": ["outbound"]},{"chain": ["vpn"]}]}
    ]);
    assert!(
        validate(configs.clone())
            .unwrap()
            .wireguard_endpoints
            .is_empty()
    );
    configs.as_array_mut().unwrap().push(json!({
        "address":"127.0.0.1:1080","protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":"another"}]
    }));
    assert_eq!(validate(configs).unwrap().wireguard_endpoints.len(), 1);
}

fn assert_inactive(configs: &Value) {
    let validated = validate(configs.clone()).unwrap();
    assert!(validated.wireguard_endpoints.is_empty());
    assert_eq!(validated.dns_groups.len(), 1);
    assert_eq!(validated.dns_groups[0].name, "direct");

    let mut invalid = configs.clone();
    invalid[0]["dns_servers"][0]["client_chain"][0]["protocol"]["mtu"] = json!(9000);
    assert!(validate(invalid).is_err());

    let mut conflict = configs.clone();
    let mut second = client();
    second["protocol"]["pre_shared_key"] = json!(key(99));
    conflict[0]["dns_servers"][0]["client_chain"] =
        json!({"chain": [{"pool": [client(), second]}]});
    let error = validate(conflict).err().unwrap();
    assert!(error.to_string().contains("conflicting"), "{error}");
}

fn assert_referenced(configs: &Value, root: Value) {
    let mut referenced = configs.clone();
    referenced[2] = root;
    referenced[2]["dns"] = json!({"servers": "unused"});
    let validated = validate(referenced).unwrap();
    assert!(
        validated
            .dns_groups
            .iter()
            .any(|group| group.name == "unused")
    );
    assert!(
        validated
            .wireguard_endpoints
            .iter()
            .any(|device| device.inbound.is_none())
    );
}

#[test]
fn unused_wireguard_dns_groups_validate_without_starting_devices() {
    use crate::config::test_support::tun_config_for_platform;

    let configs = json!([
        {"dns_group": "unused", "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": [client()]}]},
        {"dns_group": "direct", "dns_servers": ["system"]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}},
    ]);
    assert_inactive(&configs);
    for root in [
        json!({"address": "0.0.0.0:1080", "protocol": {"type": "socks"}}),
        tun_config_for_platform(json!({"device_fd": 7, "rules": "block-all"})),
        server(),
    ] {
        assert_referenced(&configs, root);
    }
    assert_composed(configs);
}

fn assert_composed(mut composed: Value) {
    composed[2]["dns"] = json!({"servers": ["unused", "direct"]});
    let validated = validate(composed).unwrap();
    assert_eq!(validated.wireguard_endpoints.len(), 1);
    assert_eq!(validated.dns_groups.len(), 2);
    assert!(
        validated
            .dns_groups
            .iter()
            .all(|group| group.name != "unused")
    );
}

fn discarded_group() -> ValidatedConfigs {
    let mut client = client();
    client["name"] = json!("dns-vpn");
    client["protocol"]["peer_client_chain"] = json!("direct");
    validate(json!([
        {"clash_api_address":"127.0.0.1:0","secret":"test"},
        {"dns_group":"unused","dns_servers":[{"url":"tcp://192.0.2.53","client_chain":client}]}
    ]))
    .unwrap()
}

#[test]
fn discarded_dns_groups_keep_normalized_catalog_leaves() {
    let validated = discarded_group();
    assert!(validated.dns_groups.is_empty());
    assert!(validated.wireguard_endpoints.is_empty());
    let catalog = validated.catalog.unwrap();
    let crate::control::catalog::CatalogNode::Leaf(client) = &catalog.nodes["dns-vpn"] else {
        panic!()
    };
    let ResolvedClientProxyConfig::Wireguard(config) = &client.protocol else {
        panic!()
    };
    assert!(!config.endpoint_id.is_empty());
    assert!(config.peer_client_chain.is_some());
    assert!(config.connector.is_none());
    assert_eq!(config.resource_limits.max_tcp_connections, Some(256));
}
