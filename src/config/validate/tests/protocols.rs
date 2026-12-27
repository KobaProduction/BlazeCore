use super::*;

use serde_json::Value;
const KEY: &str = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
#[test]
fn native_vless_configuration_rejects_ambiguous_vision_and_secrets() {
    let hop = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    let client = json!({
        "type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000",
        "encryption": format!("mlkem768x25519plus.native.0rtt.{KEY}"), "vision": true,
    });
    let server = json!({
        "type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000",
        "decryption": format!("mlkem768x25519plus.native.600s.{KEY}"), "vision": true,
    });
    check_outer_client(&client, &hop);
    check_outer_server(&server);
    check_invalid_client(&client, &hop);
    check_invalid_server(&server);
    check_disabled(&client, &server, &hop);
}

fn check_outer_client(client: &Value, hop: &NetLocation) {
    let mut client_config = serde_json::from_value(client.clone()).unwrap();
    validate_client_proxy_config(&mut client_config, &NamedPems::default(), hop, None).unwrap();
    for outer in ["TLS", "REALITY"] {
        let error = validate_client_vision_protocol(true, &client_config, outer).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outer TLS/REALITY vision: false")
        );
        assert!(!error.to_string().contains(KEY));
        validate_client_vision_protocol(false, &client_config, outer).unwrap();
    }
}
fn validate_server(value: Value) -> std::io::Result<ResolvedServerProxyConfig> {
    let config = serde_json::from_value(value).unwrap();
    resolve_server_proxy_config(
        config,
        &Fixture::default().bindings(),
        ServerProtocolContext::Stream,
    )
}
fn check_outer_server(server: &Value) {
    let server_config = validate_server(server.clone()).unwrap();
    assert!(
        validate_resolved_server_vision(true, &server_config)
            .unwrap_err()
            .to_string()
            .contains("outer TLS/REALITY vision: false")
    );
    validate_resolved_server_vision(false, &server_config).unwrap();
}
fn check_invalid_client(client: &Value, hop: &NetLocation) {
    for (key, value) in [
        ("encryption", json!("none")),
        ("encryption", json!("invalid-secret-do-not-log")),
        ("h2mux", json!({})),
    ] {
        let mut value_config = client.clone();
        value_config[key] = value;
        let mut config = serde_json::from_value(value_config).unwrap();
        let error = validate_client_proxy_config(&mut config, &NamedPems::default(), hop, None)
            .unwrap_err();
        assert!(!error.to_string().contains("do-not-log"));
        assert!(!format!("{config:?}").contains("do-not-log"));
    }
}
fn check_invalid_server(server: &Value) {
    for (key, value) in [
        ("decryption", json!("none")),
        ("decryption", json!("invalid-secret-do-not-log")),
        ("fallback", json!("127.0.0.1:80")),
        ("encryption_limits", json!({"max_replays": 0})),
    ] {
        let mut config = server.clone();
        config[key] = value;
        let error = validate_server(config).unwrap_err();
        assert!(!error.to_string().contains("do-not-log"));
    }
}
fn check_disabled(client: &Value, server: &Value, hop: &NetLocation) {
    for disabled in ["", "none"] {
        let mut config = client.clone();
        config["encryption"] = json!(disabled);
        config["vision"] = json!(false);
        let mut config = serde_json::from_value(config).unwrap();
        validate_client_proxy_config(&mut config, &NamedPems::default(), hop, None).unwrap();
        validate_client_vision_protocol(true, &config, "TLS").unwrap();
        let mut config = server.clone();
        config["decryption"] = json!(disabled);
        config["vision"] = json!(false);
        validate_resolved_server_vision(true, &validate_server(config).unwrap()).unwrap();
    }
}

#[test]
fn server_protocol_context_enforces_transport_and_termination() {
    use serde_json::json;
    for (value, valid_context) in [
        (
            json!({"type": "hysteria2", "password": "secret"}),
            ServerProtocolContext::Quic,
        ),
        (
            json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "secret"}),
            ServerProtocolContext::Quic,
        ),
        (
            json!({"type": "naive", "users": [{"username": "user", "password": "secret"}]}),
            ServerProtocolContext::Tls,
        ),
    ] {
        check_context(value, valid_context);
    }
    check_quic_listeners();
}
fn check_context(value: Value, valid_context: ServerProtocolContext) {
    for context in [
        ServerProtocolContext::Stream,
        ServerProtocolContext::Tls,
        ServerProtocolContext::Quic,
    ] {
        let protocol = serde_json::from_value(value.clone()).unwrap();
        let result = resolve_server_proxy_config(protocol, &Fixture::default().bindings(), context);
        assert_eq!(result.is_ok(), context == valid_context);
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!error.to_string().contains("secret"));
        }
    }
}
fn check_quic_listeners() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    for protocol in [
        json!({"type": "hysteria2", "password": "secret"}),
        json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "secret"}),
    ] {
        let configs = serde_json::from_value(json!([{
            "address": "127.0.0.1:9000", "transport": "quic", "protocol": protocol,
            "quic_settings": {"cert": cert.cert.pem(), "key": cert.signing_key.serialize_pem()}
        }]))
        .unwrap();
        assert!(create_server_configs(configs).is_ok());
    }
}

#[test]
fn nested_structure_errors_precede_protocol_field_errors() {
    let config = serde_json::from_value(serde_json::json!({
        "address": "example.com:443",
        "protocol": {
            "type": "reality", "public_key": "invalid",
            "protocol": {"type": "websocket", "protocol": {"type": "direct"}}
        }
    }))
    .unwrap();
    let error = resolve_client_config(config, None, &NamedPems::default(), GlobalLimits::default())
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "direct cannot be used as an inner proxy protocol"
    );
}

#[test]
fn tls_sni_distinguishes_inheritance_disable_and_override() {
    let hop = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    for (sni, valid) in [
        (NoneOrOne::Unspecified, false),
        (NoneOrOne::None, true),
        (NoneOrOne::One("example.com".to_owned()), true),
        (NoneOrOne::One("invalid name".to_owned()), false),
    ] {
        let mut protocol = tls_with_sni(sni);
        assert_eq!(
            validate_client_proxy_config(
                &mut protocol,
                &NamedPems::default(),
                &hop,
                Some("invalid name")
            )
            .is_ok(),
            valid,
        );
    }
}
fn tls_with_sni(sni: NoneOrOne<String>) -> ClientProxyConfig {
    let mut protocol = serde_json::from_value(serde_json::json!({
        "type": "tls", "protocol": {"type": "socks"}
    }))
    .unwrap();
    let ClientProxyConfig::Tls(ref mut tls) = protocol else {
        unreachable!()
    };
    tls.sni_hostname = sni;
    protocol
}
#[test]
fn reality_sni_defaults_only_at_the_outer_client_layer() {
    let protocol = serde_json::json!({
        "type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "protocol": {"type": "socks"}
    });
    for (address, protocol, valid) in [
        ("example.com:443", protocol.clone(), true),
        ("127.0.0.1:443", protocol.clone(), false),
        (
            "example.com:443",
            serde_json::json!({"type": "websocket", "protocol": protocol}),
            false,
        ),
    ] {
        let value = json!({"address":address,"protocol":protocol});
        assert_eq!(accepts_client(value), valid);
    }
}

fn accepts_client(value: Value) -> bool {
    let config = serde_json::from_value(value).unwrap();
    resolve_client_config(config, None, &NamedPems::default(), GlobalLimits::default()).is_ok()
}
#[test]
fn reality_mldsa_client_key_validation() {
    let (_, valid) = crate::reality::generate_mldsa65_keypair().unwrap();
    for (key, expected) in [
        (None, true),
        (Some(valid.as_str()), true),
        (Some(""), false),
        (Some("AA"), false),
        (Some("invalid!"), false),
    ] {
        assert_eq!(accepts_client(reality_client(key)), expected);
    }
}
fn reality_client(key: Option<&str>) -> Value {
    let mut value = serde_json::json!({
        "address": "cover.test:443", "protocol": {
            "type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "protocol": {"type": "socks"}
        }
    });
    if let Some(key) = key {
        value["protocol"]["mldsa65_verify"] = key.into();
    }
    value
}

#[tokio::test]
async fn reality_mldsa_server_seed_validation() {
    let (valid, _) = crate::reality::generate_mldsa65_keypair().unwrap();
    for (seed, expected) in [
        (None, true),
        (Some(valid.as_str()), true),
        (Some(""), false),
        (Some("AA"), false),
        (Some("invalid!"), false),
    ] {
        let mut value = serde_json::json!({
            "address": "0.0.0.0:4443", "protocol": {"type": "tls", "reality_targets": {
                "cover.test": {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "dest": "cover.test:443", "protocol": {"type": "socks"}}
            }}
        });
        if let Some(seed) = seed {
            value["protocol"]["reality_targets"]["cover.test"]["mldsa65_seed"] = seed.into();
        }
        let result = validate_configs_test(vec![serde_json::from_value(value).unwrap()]).await;
        assert_eq!(result.is_ok(), expected, "{result:?}");
    }
}
