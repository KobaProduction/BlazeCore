use super::*;
#[cfg(feature = "wireguard")]
use crate::config::{Config, ResolvedClientProxyConfig, ServerProxyConfig};
use serde_json::{Value, json};

mod carriers;
#[cfg(feature = "wireguard")]
mod clients;
#[cfg(feature = "wireguard")]
mod identities;
mod providers;

fn key(byte: u8) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

fn client() -> Value {
    use base64::Engine;
    let public = PublicKey::from(&StaticSecret::from([41; 32]));
    json!({
        "address": "vpn.example:51820",
        "protocol": {
            "type": "wireguard", "private_key": key(42),
            "public_key": base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
            "addresses": ["10.77.0.2/32", "fd77::2/128"],
        },
    })
}

fn server() -> Value {
    use base64::Engine;
    let public = PublicKey::from(&StaticSecret::from([42; 32]));
    json!({
        "address": "[::]:51820",
        "protocol": {
            "type": "wireguard", "private_key": key(41), "addresses": ["10.77.0.1/32"],
            "peers": [{"public_key": base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
                       "allowed_ips": ["10.77.0.2/32"]}],
        },
        "rules": "block-all",
    })
}

#[cfg(feature = "wireguard")]
#[test]
fn servers_inherit_global_default_dns_before_device_extraction() {
    let validated = validate(json!([
        {"global_settings": {"default_dns": {"servers": "selected"}}},
        {"dns_group": "selected", "dns_servers": "tcp://192.0.2.53"},
        server()
    ]))
    .unwrap();
    assert_eq!(
        validated.wireguard_endpoints[0]
            .inbound
            .as_ref()
            .unwrap()
            .dns
            .as_ref()
            .unwrap()
            .resolved_group(),
        Some("selected")
    );
}

#[cfg(feature = "wireguard")]
#[test]
fn servers_keep_inbound_sniff_setting() {
    for sniff in [false, true] {
        let mut config = server();
        config["sniff"] = json!(sniff);
        let validated = validate(json!([config])).unwrap();
        let inbound = validated.wireguard_endpoints[0].inbound.as_ref().unwrap();
        assert_eq!(inbound.sniff, sniff);
    }
}

#[cfg(feature = "wireguard")]
fn proxied_server() -> Value {
    let mut config = server();
    config.as_object_mut().unwrap().remove("address");
    config["protocol"]["peer_client_chain"] = json!("direct");
    config["protocol"]["peers"][0]["endpoint"] = json!("peer.example:51820");
    config["protocol"]["peers"][0]["persistent_keepalive"] = json!(25);
    config
}

#[cfg(feature = "wireguard")]
#[test]
fn proxied_servers_with_shared_keys_require_distinct_names() {
    let mut first = proxied_server();
    let mut second = first.clone();
    assert!(
        validate(json!([first, second]))
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate WireGuard server identity")
    );
    first["protocol"]["wireguard_name"] = json!("first");
    second["protocol"]["wireguard_name"] = json!("second");
    let validated = validate(json!([first, second])).unwrap();
    assert_eq!(validated.wireguard_endpoints[0].id, "server:name:Zmlyc3Q");
    assert_eq!(validated.wireguard_endpoints[1].id, "server:name:c2Vjb25k");
}

#[cfg(feature = "wireguard")]
fn check_invalid_addresses() {
    for address in [
        json!("0.0.0.0:0"),
        json!("[::]:0"),
        json!("[fe80::1%3]:0"),
        json!("localhost:51820"),
        json!("127.0.0.1:51820-51821"),
        json!(["127.0.0.1:51820", "127.0.0.1:51821"]),
    ] {
        let mut config = server();
        config["address"] = address;
        assert!(validate(json!([config])).is_err());
    }
}

#[cfg(feature = "wireguard")]
fn check_explicit_policy() {
    for rules in [Value::Null, json!([])] {
        let mut config = server();
        config["rules"] = rules;
        assert!(
            validate(json!([config]))
                .err()
                .unwrap()
                .to_string()
                .contains("WireGuard server requires nonempty explicit rules")
        );
    }
    let mut config = server();
    config.as_object_mut().unwrap().remove("rules");
    assert!(validate(json!([config])).is_err());
}

#[cfg(feature = "wireguard")]
#[test]
fn servers_parse_literal_binds_and_reject_duplicates_and_implicit_policy() {
    for address in ["0.0.0.0:51820", "[::]:51820", "[fe80::1%3]:51820"] {
        let mut config = server();
        config["address"] = json!(address);
        let validated = validate(json!([config])).unwrap();
        assert!(validated.configs.is_empty());
        assert_eq!(
            validated.wireguard_endpoints[0].listen,
            Some(address.parse().unwrap())
        );
    }
    assert!(
        validate(json!([server(), server()]))
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate")
    );
    check_invalid_addresses();
    check_explicit_policy();
}

#[test]
fn empty_rule_groups_are_rejected_during_deserialization() {
    let source = r#"{"version":1,"rule_sets":{"empty":{"type":"rules","rules":[]}}}"#;
    let error = crate::config::load_config_str(source).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("invalid_routing_policy at /rule_sets/empty"),
        "{error}"
    );
}

#[test]
fn servers_reject_conflicting_bind_fields() {
    for fields in [
        json!({"address": "127.0.0.1:51820", "addresses": ["[::]:51820", "127.0.0.1:51821"]}),
        json!({"address": "127.0.0.1:51820", "path": "/unused.sock"}),
        json!({"addresses": ["[::]:51820"], "path": "/unused.sock"}),
    ] {
        let mut config = server();
        let object = config.as_object_mut().unwrap();
        object.remove("address");
        object.extend(fields.as_object().unwrap().clone());
        assert!(validate(json!([config])).is_err(), "accepted {fields}");
    }
}

#[cfg(feature = "wireguard")]
#[test]
fn servers_reject_port_range_syntax_for_a_single_distinct_port() {
    for address in [
        "127.0.0.1:51820-51820",
        "127.0.0.1:51820,51820",
        "[::]:51820-51820",
        "[fe80::1%3]:51820,51820",
    ] {
        let mut config = server();
        config["address"] = json!(address);
        assert!(validate(json!([config])).is_err(), "accepted {address}");
    }
}

#[cfg(feature = "wireguard")]
#[test]
fn proxied_servers_roundtrip_without_a_listener_and_require_return_mappings() {
    let mut config = proxied_server();
    let raw: Vec<Config> =
        serde_json::from_str(&serde_json::to_string(&json!([config])).unwrap()).unwrap();
    let serialized = serde_json::to_value(raw).unwrap();
    assert!(serialized[0].as_object().unwrap().get("address").is_none());
    let validated =
        super::super::create_server_configs(serde_json::from_value(serialized).unwrap()).unwrap();
    assert!(validated.wireguard_endpoints[0].listen.is_none());
    for (pointer, value) in [
        ("/protocol/peers/0/endpoint", Value::Null),
        ("/protocol/peers/0/persistent_keepalive", json!(0)),
        ("/protocol/peer_client_chain", Value::Null),
    ] {
        let mut invalid = config.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert!(validate(json!([invalid])).is_err(), "accepted {pointer}");
    }
    config["address"] = json!("0.0.0.0:51820");
    assert!(validate(json!([config])).is_err());
}

#[cfg(feature = "wireguard")]
fn check_udp_transport() {
    let mut explicit = client();
    explicit["transport"] = json!("udp");
    assert_eq!(
        validate(copies(explicit))
            .unwrap()
            .wireguard_endpoints
            .len(),
        1
    );
    let mut explicit = server();
    explicit["transport"] = json!("udp");
    validate(json!([explicit])).unwrap();
}

#[cfg(feature = "wireguard")]
#[test]
fn wireguard_implies_udp_and_rejects_stream_transport_settings() {
    for transport in ["tcp", "quic"] {
        let mut client = client();
        client["transport"] = json!(transport);
        assert!(validate(copies(client)).is_err());
        let mut server = server();
        server["transport"] = json!(transport);
        assert!(validate(json!([server])).is_err());
    }
    check_udp_transport();
    let mut client = client();
    client["tcp_settings"] = json!({});
    assert!(validate(copies(client)).is_err());
    let mut server = server();
    server["tcp_settings"] = json!({});
    assert!(validate(json!([server])).is_err());
}

#[cfg(feature = "wireguard")]
#[test]
fn client_and_server_never_share_a_device() {
    let client = client();
    let mut server = server();
    server["protocol"]["private_key"] = client["protocol"]["private_key"].clone();
    server["protocol"]["peers"][0]["public_key"] = client["protocol"]["public_key"].clone();
    let mut configs = copies(client);
    configs.as_array_mut().unwrap().push(server);
    assert_eq!(validate(configs).unwrap().wireguard_endpoints.len(), 2);
}

#[cfg(feature = "wireguard")]
#[test]
fn server_overrides_reject_other_active_and_retained_fake_ranges() {
    let mut inbound = server();
    inbound["rules"] = json!([{
        "masks":"0.0.0.0/0", "action":"allow", "override_address":"198.18.0.5:443"
    }]);
    let mut config = json!([
        {"dns_group":"fake", "dns_servers":"system", "fake_ip":true},
        inbound,
    ]);
    let error = validate(config.clone()).err().unwrap();
    assert!(error.to_string().contains("rule override"), "{error}");
    config[0]["fake_ip"] = false.into();
    let mut validated = validate(config).unwrap();
    let error = validated
        .validate_network_endpoints(&["198.18.0.0/15".parse().unwrap()])
        .unwrap_err();
    assert!(error.to_string().contains("rule override"), "{error}");
}

fn validate(values: Value) -> io::Result<ValidatedConfigs> {
    super::super::create_server_configs(
        serde_json::from_str(&serde_json::to_string(&values).unwrap()).map_err(io::Error::other)?,
    )
}

#[cfg(feature = "wireguard")]
fn copies(second: Value) -> Value {
    json!([
        {"client_group": "one", "client_chains": [client()]},
        {"client_group": "two", "client_chains": [second]},
        {"address": "0.0.0.0:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [{"pool": ["one", "two", client()]}]}]},
    ])
}

const DEPRECATED_FIELDS: &[&str] = &[
    "peers",
    "endpoint",
    "wireguard_name",
    "inbound",
    "listen",
    "outer_client_chain",
    "upstream_client_chain",
];

#[test]
fn old_endpoint_forms_and_client_peer_lists_are_rejected() {
    let parse = |value: Value| {
        super::super::load_config_str(&blazecore_test_support::config::to_string(&value).unwrap())
    };
    let group = |client| json!([{"client_group":"current","client_chains":[client]}]);
    parse(group(client())).expect("current WireGuard client schema");

    for value in [
        json!([{"wireguard": "old", "private_key": key(42), "addresses": ["10.77.0.2/32"], "peers": []}]),
        json!([{"client_group": "old", "client_chains": [{"protocol": {"type": "wireguard", "endpoint": "old"}}]}]),
    ] {
        assert!(parse(value).is_err());
    }
    for &field in DEPRECATED_FIELDS {
        let mut invalid = client();
        invalid["protocol"][field] = json!([]);
        assert!(parse(group(invalid)).is_err(), "accepted {field}");
    }
}
