use super::*;
use serde_json::{Value, json};

pub(super) fn reject_constructor() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for config in invalid_protocol_configs(available_address()) {
        std::fs::write(&path, config).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(["check", "-t", "1"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!error.contains("panicked"), "{error}");
        assert!(!error.contains("do-not-log-this-secret"), "{error}");
    }
}

pub(super) fn reject_server() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for config in invalid_server_protocol_configs(available_address())
        .into_iter()
        .chain(invalid_server_auth_configs(available_address()))
    {
        std::fs::write(&path, config).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(["--no-reload", "-t", "1"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!error.contains("panicked"), "{error}");
        assert!(!error.contains("do-not-log-this-secret"), "{error}");
    }
}

pub(super) fn invalid_protocol_configs(address: SocketAddr) -> Vec<String> {
    let padding = json!({"type": "anytls", "password": "test", "padding_scheme": ["stop=invalid"]});
    let mut protocols = reality_variants();
    protocols.extend([
        padding.clone(),
        json!({"type": "tls", "protocol": {"type": "direct"}}),
        json!({"type": "shadowtls", "password": "test", "protocol": {"type": "direct"}}),
        json!({"type": "websocket", "protocol": {"type": "direct"}}),
    ]);
    let mut configs = client_configs(address, &protocols);
    add_handshakes(&mut configs, address, invalid_chains(protocols));
    configs.push(
        blazecore_test_support::config::to_string(
            &json!([{"address": address.to_string(), "protocol": padding}]),
        )
        .unwrap(),
    );
    configs.extend(invalid_server_protocol_configs(address));
    configs.extend(invalid_server_auth_configs(address));
    configs
}

fn invalid_server_auth_configs(address: SocketAddr) -> Vec<String> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let empty = json!({"type": "trojan", "password": ""});
    let tls_target = json!({"cert": cert.cert.pem(), "key": cert.signing_key.serialize_pem(), "protocol": empty});
    let xhttp = json!({"type": "xhttp", "protocol": empty});
    let mut protocols = auth_protocols(empty, &xhttp, &tls_target);
    let pem = cert.cert.pem();
    let key = cert.signing_key.serialize_pem();
    append_tls_auth(&mut protocols, tls_target, &pem, &key);
    append_passwords(&mut protocols);
    convert_configs(address, protocols, xhttp, &pem, &key)
}

fn invalid_server_protocol_configs(address: SocketAddr) -> Vec<String> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let protocols = invalid_transports(&cert.cert.pem(), &cert.signing_key.serialize_pem());
    protocols
        .into_iter()
        .map(|protocol| {
            blazecore_test_support::config::to_string(&json!([{
                "address": address.to_string(), "protocol": protocol
            }]))
            .unwrap()
        })
        .collect()
}

fn reality_variants() -> Vec<Value> {
    let reality = sample_reality();
    let mut bad_key = reality.clone();
    bad_key["public_key"] = json!("invalid");
    let bad_sni = with_sni(&reality, "invalid name");
    let ipv4_sni = with_sni(&reality, "127.0.0.1");
    let ipv6_sni = with_sni(&reality, "::1");
    let mut nested_direct = reality.clone();
    nested_direct["protocol"] = json!({"type": "direct"});
    let mut missing_sni = reality;
    missing_sni.as_object_mut().unwrap().remove("sni_hostname");
    vec![
        bad_key,
        bad_sni,
        missing_sni,
        ipv4_sni,
        ipv6_sni,
        nested_direct,
    ]
}

fn client_configs(address: SocketAddr, protocols: &[Value]) -> Vec<String> {
    protocols
        .iter()
        .map(|protocol| {
            blazecore_test_support::config::to_string(&json!([{
                "address": address.to_string(), "protocol": {"type": "http"},
                "rules": [{"masks": "0.0.0.0/0", "client_proxy": {
                    "address": "127.0.0.1:443", "protocol": protocol
                }}]
            }]))
            .unwrap()
        })
        .collect()
}

fn invalid_chains(protocols: Vec<Value>) -> Vec<Value> {
    let mut invalid_chains: Vec<_> = protocols
        .into_iter()
        .map(|protocol| {
            json!({
                "address": "127.0.0.1:443", "protocol": protocol
            })
        })
        .collect();
    invalid_chains.extend([
        json!("missing-group"),
        json!(["direct", "direct"]),
        json!({"address": "127.0.0.1:443", "protocol": {
            "type": "tls", "cert": "-----BEGIN CERTIFICATE-----bad",
            "key": "-----BEGIN PRIVATE KEY-----bad", "protocol": {"type": "socks"}
        }}),
    ]);
    invalid_chains
}

fn add_handshakes(configs: &mut Vec<String>, address: SocketAddr, invalid_chains: Vec<Value>) {
    for chain in invalid_chains {
        for protocol in super::validation::handshake_protocols(chain) {
            configs.push(
                blazecore_test_support::config::to_string(&json!([{
                    "address": address.to_string(), "protocol": protocol
                }]))
                .unwrap(),
            );
        }
    }
}

fn auth_protocols(empty: Value, xhttp: &Value, tls_target: &Value) -> Vec<Value> {
    let mut xhttp_tls_target = tls_target.clone();
    xhttp_tls_target["protocol"] = xhttp.clone();
    vec![
        empty.clone(),
        xhttp.clone(),
        json!({"type": "tls", "default_target": xhttp_tls_target}),
        json!({"type": "snell", "cipher": "aes-128-gcm", "password": ""}),
        json!({"type": "shadowsocks", "cipher": "aes-128-gcm", "password": ""}),
        json!({"type": "trojan", "password": "do-not-log-this-secret", "shadowsocks": {"cipher": "aes-128-gcm", "password": ""}}),
        json!({"type": "anytls", "users": [{"password": "do-not-log-this-secret"}, {"password": ""}]}),
        json!({"type": "websocket", "targets": {"protocol": empty}}),
        json!({"type": "tls", "default_target": tls_target}),
        json!({"type": "tls", "tls_targets": {"localhost": tls_target}}),
        json!({"type": "tls", "reality_targets": {"localhost": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dest": "localhost:443", "protocol": empty
        }}}),
        json!({"type": "tls", "shadowtls_targets": {"localhost": {
            "password": "do-not-log-this-secret", "handshake": {"address": "localhost:443"}, "protocol": empty
        }}}),
    ]
}

fn append_tls_auth(protocols: &mut Vec<Value>, tls_target: Value, cert: &str, key: &str) {
    for handshake in [
        json!({"address": "localhost:443"}),
        json!({"cert": cert, "key": key}),
    ] {
        protocols.push(json!({"type": "tls", "shadowtls_targets": {"localhost": {
            "password": "", "handshake": handshake, "protocol": {"type": "socks"}
        }}}));
    }
    let mut naive = tls_target;
    naive["protocol"] = json!({"type": "naive", "users": [
        {"username": "valid", "password": "do-not-log-this-secret"},
        {"username": "invalid", "password": ""}
    ]});
    protocols.push(json!({"type": "tls", "default_target": naive}));
}

fn append_passwords(protocols: &mut Vec<Value>) {
    for cipher in ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"] {
        for password in ["", "eA=="] {
            protocols.push(json!({"type": "shadowsocks", "cipher": cipher, "password": password}));
        }
    }
    for protocol_type in ["http", "socks", "mixed"] {
        protocols.push(json!({"type": protocol_type, "username": "user", "password": ""}));
        protocols.push(json!({"type": protocol_type, "username": "user"}));
        if protocol_type != "http" {
            protocols.push(json!({"type": protocol_type, "password": "do-not-log-this-secret"}));
            protocols.push(json!({"type": protocol_type, "username": "u".repeat(256), "password": "do-not-log-this-secret"}));
        }
    }
}

fn append_quic(configs: &mut Vec<Value>, address: SocketAddr, xhttp: Value, cert: &str, key: &str) {
    for protocol in [
        xhttp,
        json!({"type": "hysteria2", "password": ""}),
        json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": ""}),
    ] {
        configs.push(json!([{
            "address": address.to_string(), "transport": "quic", "protocol": protocol,
            "quic_settings": {"cert": cert, "key": key}
        }]));
    }
}

fn convert_configs(
    address: SocketAddr,
    protocols: Vec<Value>,
    xhttp: Value,
    cert: &str,
    key: &str,
) -> Vec<String> {
    let mut configs: Vec<_> = protocols
        .into_iter()
        .map(|protocol| {
            json!([{
                "address": address.to_string(), "protocol": protocol
            }])
        })
        .collect();
    append_quic(&mut configs, address, xhttp, cert, key);
    configs
        .into_iter()
        .map(|config| blazecore_test_support::config::to_string(&config).unwrap())
        .collect()
}

fn add_wrapped(protocols: &mut Vec<Value>, inner: Value, cert: &str, key: &str) {
    protocols.push(inner.clone());
    protocols.push(json!({"type": "xhttp", "protocol": inner}));
    protocols.push(json!({"type": "websocket", "targets": {"protocol": inner}}));
    protocols.push(json!({"type": "tls", "shadowtls_targets": {"localhost": {
            "password": "do-not-log-this-secret", "handshake": {"address": "localhost:443"}, "protocol": inner
        }}}));
    if inner["type"] != "naive" {
        let tls_target = json!({"cert": cert, "key": key, "protocol": inner});
        protocols.push(json!({"type": "tls", "default_target": tls_target}));
        protocols.push(json!({"type": "tls", "tls_targets": {"localhost": tls_target}}));
        protocols.push(json!({"type": "tls", "reality_targets": {"localhost": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dest": "localhost:443", "protocol": inner
            }}}));
    }
}

fn invalid_transports(cert: &str, key: &str) -> Vec<Value> {
    let mut protocols = Vec::new();
    for inner in [
        json!({"type": "hysteria2", "password": "do-not-log-this-secret"}),
        json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "do-not-log-this-secret"}),
        json!({"type": "naive", "users": [{"username": "user", "password": "do-not-log-this-secret"}]}),
    ] {
        add_wrapped(&mut protocols, inner, cert, key);
    }
    add_vision(&mut protocols, cert, key);
    protocols
}

fn add_vision(protocols: &mut Vec<Value>, cert: &str, key: &str) {
    for inner in [
        json!({"type": "trojan", "password": "do-not-log-this-secret"}),
        json!({"type": "naive", "users": [{"username": "user", "password": "do-not-log-this-secret"}]}),
    ] {
        let target = json!({"cert": cert, "key": key, "vision": true, "protocol": inner});
        protocols.push(json!({"type": "tls", "default_target": target}));
        protocols.push(json!({"type": "tls", "tls_targets": {"localhost": target}}));
        protocols.push(json!({"type": "tls", "reality_targets": {"localhost": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dest": "localhost:443", "vision": true, "protocol": inner
        }}}));
    }
}

fn with_sni(reality: &Value, sni: &str) -> Value {
    let mut updated = reality.clone();
    updated["sni_hostname"] = json!(sni);
    updated
}

fn sample_reality() -> Value {
    json!({
        "type": "reality", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sni_hostname": "example.com", "protocol": {"type": "socks"}
    })
}
