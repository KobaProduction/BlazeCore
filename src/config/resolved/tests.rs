use super::*;
use crate::config::{
    ClientChain, ClientChainHop, ClientConfigGroup, ValidatedConfigs, create_server_configs,
};
#[cfg(all(any(unix, windows), feature = "wireguard"))]
use crate::{config::test_support::tun_config_for_platform, control::catalog::CatalogNode};
use serde_json::{Value, json};

fn compile(configs: Value) -> std::io::Result<ValidatedConfigs> {
    create_server_configs(serde_json::from_value(configs).unwrap())
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
mod carriers;

fn auto_profile() -> (Value, Value) {
    let rule = json!({
        "conditions": {"network": "tcp"},
        "anti_dpi_auto": {
            "target": "https://Example.INVALID:443/health",
            "profiles": ["split"],
            "fallback_profile": "split",
            "ca_pem": "probe-ca",
        },
    });
    let configs = json!([
        {"pem": "probe-ca", "data": "missing certificate"},
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        {"rule_group": "auto", "rules": [rule.clone()]},
        {"address": "127.0.0.1:1080", "protocol": {"type": "socks"}, "rules": "auto"},
    ]);
    (rule, configs)
}
#[test]
fn resolved_auto_profile_validates_named_ca_and_preserves_wire_format() {
    let (rule, mut configs) = auto_profile();
    let error = compile(configs.clone()).err().expect("invalid probe CA");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("CA PEM contains no certificates")
    );

    let cert = rcgen::generate_simple_self_signed(vec!["example.invalid".into()]).unwrap();
    configs[0]["data"] = json!(cert.cert.pem());
    let compiled = compile(configs).unwrap();
    let ResolvedConfig::Server(server) = &compiled.configs[0] else {
        panic!("expected resolved server");
    };
    let resolved_rule = server.rules.iter().next().unwrap();
    let auto = resolved_rule.criteria.anti_dpi_auto.as_deref().unwrap();
    assert_eq!(serde_json::to_value(auto).unwrap(), rule["anti_dpi_auto"]);
}

#[test]
fn resolved_routes_preserve_identity_serialization_shape() {
    let source = super::super::ClientChain::default();
    let resolved = ResolvedClientChain::default();
    assert_eq!(
        serde_json::to_value(source).unwrap(),
        serde_json::to_value(&resolved).unwrap()
    );
    let choice = HopPlan::Choice(Box::new(ChoicePlan {
        name: "out".into(),
        group_type: GroupType::RoundRobin,
        labels: vec!["direct".into()],
        members: vec![resolved],
    }));
    let value = serde_json::to_value(choice).unwrap();
    assert_eq!(value["name"], "out");
    assert_eq!(value["labels"], serde_json::json!(["direct"]));
    assert_eq!(value["members"][0]["chain"]["protocol"]["type"], "direct");
    assert!(value.get("Choice").is_none());
}

fn client_protocols() -> [Value; 17] {
    [
        json!({"type":"direct"}),
        json!({"type":"http"}),
        json!({"type":"socks5","username":"user","password":"secret"}),
        json!({"type":"ss","cipher":"aes-128-gcm","password":"secret"}),
        json!({"type":"snell","cipher":"aes-128-gcm","password":"secret","udp_enabled":false}),
        json!({"type":"vless","user_id":"test","vision":true,"udp_enabled":false,"h2mux":{}}),
        json!({"type":"trojan","password":"secret"}),
        json!({"type":"reality","public_key":"test","protocol":{"type":"socks"}}),
        json!({"type":"shadowtls","password":"secret","protocol":{"type":"socks"}}),
        json!({"type":"tls","protocol":{"type":"socks"}}),
        json!({"type":"vmess","cipher":"aes-128-gcm","user_id":"test"}),
        json!({"type":"ws","protocol":{"type":"socks"}}),
        json!({"type":"splithttp","protocol":{"type":"socks"}}),
        json!({"type":"sudoku_mask","protocol":{"type":"socks"}}),
        json!({"type":"noop"}),
        json!({"type":"anytls","password":"secret","udp_enabled":false}),
        json!({"type":"naive","username":"user","password":"secret","padding":false}),
    ]
}
#[test]
fn resolved_client_protocol_serialization_matches_source_bytes() {
    use crate::config::test_support::Inline;
    for protocol in client_protocols() {
        let source: crate::config::ClientProxyConfig = serde_json::from_value(protocol).unwrap();
        let resolved = ResolvedClientProxyConfig::inline(source.clone());
        assert_eq!(
            serde_json::to_string(&source).unwrap(),
            serde_json::to_string(&resolved).unwrap()
        );
        assert_eq!(source.protocol_name(), resolved.protocol_name());
    }
}
fn server_protocols() -> [Value; 17] {
    [
        json!({"type":"http"}),
        json!({"type":"socks5","udp_enabled":false}),
        json!({"type":"ss","cipher":"aes-128-gcm","password":"secret"}),
        json!({"type":"snell","cipher":"aes-128-gcm","password":"secret"}),
        json!({"type":"vless","user_id":"test","vision":true}),
        json!({"type":"trojan","password":"secret"}),
        json!({"type":"tls"}),
        json!({"type":"vmess","cipher":"aes-128-gcm","user_id":"test"}),
        json!({"type":"anytls","user":{"password":"secret"}}),
        json!({"type":"ws","target":{"protocol":{"type":"socks"}}}),
        json!({"type":"splithttp","protocol":{"type":"socks"}}),
        json!({"type":"sudoku_mask","protocol":{"type":"socks"}}),
        json!({"type":"forward","target":"127.0.0.1:443"}),
        json!({"type":"hysteria2","password":"secret"}),
        json!({"type":"tuic","uuid":"test","password":"secret"}),
        json!({"type":"http+socks"}),
        json!({"type":"naive","user":{"username":"user","password":"secret"}}),
    ]
}
#[test]
fn resolved_server_protocol_serialization_matches_source_bytes() {
    use crate::config::test_support::Inline;
    for protocol in server_protocols() {
        let source: crate::config::ServerProxyConfig = serde_json::from_value(protocol).unwrap();
        let resolved = ResolvedServerProxyConfig::inline(source.clone());
        assert_eq!(
            serde_json::to_string(&source).unwrap(),
            serde_json::to_string(&resolved).unwrap()
        );
        assert_eq!(source.to_string(), resolved.to_string());
    }
}

#[test]
fn resolved_choice_payloads_are_not_source_syntax() {
    let choice = json!({"name":"out","group_type":"round-robin","labels":["direct"],
        "members":[{"chain":{"protocol":{"type":"direct"}}}]});
    assert!(serde_json::from_value::<ClientChainHop>(choice.clone()).is_err());
    assert!(serde_json::from_value::<ClientChain>(json!({"chain":[choice]})).is_err());
    assert!(
        serde_json::from_value::<ClientConfigGroup>(
            json!({"client_group":"out","client_chains":[{"chain":[choice]}]})
        )
        .is_err()
    );
}

fn server(chain: Value) -> Value {
    json!({"address":"127.0.0.1:0","protocol":{"type":"socks"},
        "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":chain}]})
}
fn chain_errors(invalid_client: &Value) -> [(Value, &'static str); 4] {
    [
        (
            json!([server(json!([invalid_client, "missing"]))]),
            "direct cannot be used as an inner",
        ),
        (
            json!([server(json!(["missing", invalid_client]))]),
            "Unknown client group: missing",
        ),
        (
            json!([server(json!([{"pool":[invalid_client, "missing"]}]))]),
            "direct cannot be used as an inner",
        ),
        (
            json!([server(json!([{"pool":["missing", invalid_client]}]))]),
            "direct cannot be used as an inner",
        ),
    ]
}

fn server_errors(invalid_client: &Value) -> [(Value, &'static str); 2] {
    [
        (
            json!([{"address":"127.0.0.1:0","protocol":{"type":"snell","cipher":"invalid","password":"secret"},
            "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":"missing"}]}]),
            "Unknown client group: missing",
        ),
        (
            json!([
                {"clash_api_address":"127.0.0.1:0","secret":"test"},
                {"rule_group":"unused","rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":invalid_client}]},
                {"address":"127.0.0.1:0","protocol":{"type":"socks"},"dns":{"fake_ip":true},
                 "rules":[{"masks":"0.0.0.0/0","action":"allow","override_address":"198.18.0.2:443"}]}
            ]),
            "rule override overlaps",
        ),
    ]
}
#[test]
fn lowering_preserves_defined_validation_precedence() {
    let invalid_client = json!({"address":"192.0.2.1:443",
        "protocol":{"type":"tls","protocol":{"type":"direct"}}});
    for (configs, expected) in chain_errors(&invalid_client)
        .into_iter()
        .chain(server_errors(&invalid_client))
    {
        let error = compile(configs).err().unwrap();
        assert!(
            error.to_string().contains(expected),
            "{error}, expected {expected}"
        );
    }
    assert_node_limit_precedes_invalid_client(invalid_client);
}
fn assert_node_limit_precedes_invalid_client(invalid_client: Value) {
    let mut groups = vec![json!({"client_group":"g0","client_chains":invalid_client})];
    for index in 1..15 {
        let previous = format!("g{}", index - 1);
        groups.push(json!({"client_group":format!("g{index}"),
            "client_chains":[{"chain":[previous]},{"chain":[previous]}]}));
    }
    let error = compile(json!(groups)).err().unwrap();
    assert!(error.to_string().contains("16384 nodes"), "{error}");
}

#[cfg(any(unix, windows))]
fn wireguard() -> Value {
    use base64::Engine;
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([41; 32]));
    json!({"name":"vpn","address":"192.0.2.99:51820","protocol":{
        "type":"wireguard",
        "private_key":base64::engine::general_purpose::STANDARD.encode([42; 32]),
        "public_key":base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
        "addresses":["10.77.0.2/32"],"mtu":1280,"peer_client_chain":"carrier"
    }})
}

#[cfg(any(unix, windows))]
#[test]
fn carrier_identity_serialization_is_flat_complete_and_ignores_runtime_handles() {
    let mut source = wireguard();
    source["protocol"]["peer_client_chain"] = json!([{"protocol":{"type":"direct"}}]);
    let source: crate::config::ClientConfig = serde_json::from_value(source).unwrap();
    let mut resolved = crate::config::test_support::client(source.clone());
    assert_eq!(
        serde_json::to_value(&source).unwrap(),
        serde_json::to_value(&resolved).unwrap()
    );
    let before = serde_json::to_value(&resolved).unwrap();
    let ResolvedClientProxyConfig::Wireguard(config) = &mut resolved.protocol else {
        panic!("expected WireGuard")
    };
    config.endpoint_id = "generation-local".into();
    assert_eq!(before, serde_json::to_value(&resolved).unwrap());
    attach_carrier_choice(&mut resolved);
    assert_ne!(before, serde_json::to_value(&resolved).unwrap());
}
#[cfg(any(unix, windows))]
fn attach_carrier_choice(resolved: &mut ResolvedClientConfig) {
    let ResolvedClientProxyConfig::Wireguard(config) = &mut resolved.protocol else {
        panic!("expected WireGuard")
    };
    config.peer_client_chain = Some(ResolvedClientChain {
        hops: OneOrSome::One(HopPlan::Choice(Box::new(ChoicePlan {
            name: "carrier".into(),
            group_type: GroupType::RoundRobin,
            labels: vec!["0".into(), "1".into()],
            members: vec![
                ResolvedClientChain::default(),
                ResolvedClientChain::default(),
            ],
        }))),
    });
}
