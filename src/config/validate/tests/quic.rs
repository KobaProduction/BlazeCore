use super::*;

use crate::config::test_support::tun_config_for_platform;
use serde_json::{Value, json};

#[test]
fn xhttp_split_capacity_uses_candidate_global_stream_limit() {
    for version in ["h1", "h2", "h3"] {
        for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
            for connections in [1, 2] {
                check_limits(version, mode, connections);
            }
        }
    }
}

fn check_limits(version: &str, mode: &str, connections: u32) {
    let client = split_client(version, mode, connections);
    for stream_limit in [None, Some(1), Some(2)] {
        let valid =
            version == "h1" || mode == "stream-one" || connections == 2 || stream_limit != Some(1);
        for entry in split_entries(&client) {
            check_entry(entry, stream_limit, valid);
        }
    }
}

fn split_client(version: &str, mode: &str, connections: u32) -> Value {
    json!({
        "address": "127.0.0.1:443",
        "transport": if version == "h3" { "quic" } else { "tcp" },
        "protocol": {
            "type": "xhttp", "http_version": version, "mode": mode,
            "pool": {"max_connections": connections, "max_h1_connections": 2},
            "limits": {"max_requests_per_connection": 2},
            "protocol": {"type": "socks"}
        }
    })
}
fn split_entries(client: &Value) -> [Value; 5] {
    let rules = json!([{"masks": "0.0.0.0/0", "action": "allow", "client_chain": client}]);
    [
        json!({"client_group": "proxy", "client_chains": client}),
        json!({"address": "0.0.0.0:1080", "protocol": {"type": "socks"}, "rules": rules}),
        json!({"dns_group": "dns", "dns_servers": [{"url": "https://1.1.1.1/dns-query", "client_chain": client}]}),
        tun_config_for_platform(json!({"device_fd": 1, "rules": rules})),
        json!({"address": "0.0.0.0:1080", "protocol": {"type": "websocket", "targets": [{"protocol": {"type": "socks"}, "override_rules": rules}]}}),
    ]
}

fn check_entry(entry: Value, stream_limit: Option<u32>, valid: bool) {
    let configs = serde_json::from_value(json!([
        entry,
        {"global_settings": {"max_streams_per_connection": stream_limit}}
    ]))
    .unwrap();
    let result = create_server_configs(configs);
    assert_eq!(
        result.is_ok(),
        valid,
        "limit={stream_limit:?}, entry={entry}: {:?}",
        result.as_ref().err()
    );
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("at least two request lanes"));
    }
}

#[test]
fn hybrid_only_rejects_vision_and_tuic_early_handshakes() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls_target = serde_json::json!({
        "cert": cert.cert.pem(), "key": cert.signing_key.serialize_pem(),
        "key_exchange_groups": ["X25519MLKEM768"], "vision": true,
        "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
    });
    for protocol in [
        serde_json::json!({"type": "tls", "tls_targets": {"localhost": tls_target}}),
        serde_json::json!({"type": "tls", "default_tls_target": tls_target}),
    ] {
        check_hybrid_server(protocol);
    }
    check_hybrid_client();
    check_early_handshake(cert.cert.pem(), cert.signing_key.serialize_pem());
}
fn check_hybrid_server(protocol: Value) {
    let server: ServerProxyConfig = serde_json::from_value(protocol).unwrap();
    let error = resolve_server_proxy_config(
        server,
        &Fixture::default().bindings(),
        ServerProtocolContext::Stream,
    )
    .unwrap_err();
    assert!(error.to_string().contains("hybrid-only"), "{error}");
}

fn check_hybrid_client() {
    let client: ClientProxyConfig = serde_json::from_value(serde_json::json!({
        "type": "tls", "key_exchange_groups": ["SecP256r1MLKEM768"], "vision": true,
        "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
    }))
    .unwrap();
    assert!(
        validate_client_proxy_structure(&client)
            .unwrap_err()
            .to_string()
            .contains("hybrid-only")
    );
}

fn check_early_handshake(cert: String, key: String) {
    let server: ServerConfig = serde_json::from_value(serde_json::json!({
            "address": "0.0.0.0:443", "transport": "quic",
            "quic_settings": {"cert": cert, "key": key, "key_exchange_groups": ["X25519MLKEM768"]},
            "protocol": {"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "test", "zero_rtt_handshake": true}
        })).unwrap();
    let error = resolve_server_config(
        server,
        &Fixture::default().bindings(),
        WorkerCount::STANDALONE,
    )
    .unwrap_err();
    assert!(error.to_string().contains("zero_rtt_handshake"));
}

#[test]
fn quic_allowlists_cannot_be_ignored_by_direct_or_later_hops() {
    for groups in [
        None,
        Some(json!(["X25519MLKEM768"])),
        Some(json!(["X25519"])),
    ] {
        let mut settings = json!({});
        if let Some(ref groups) = groups {
            settings["key_exchange_groups"] = groups.clone();
        }
        check_direct(&settings, groups.is_some());
        check_proxy(&settings, groups.is_some());
    }
}
fn check_direct(settings: &Value, restricted: bool) {
    let direct =
        json!({"protocol": {"type": "direct"}, "transport": "quic", "quic_settings": settings});
    let config: ClientConfig = serde_json::from_value(direct).unwrap();
    let result =
        resolve_client_config(config, None, &NamedPems::default(), GlobalLimits::default());
    assert_eq!(result.is_err(), restricted);
}

fn check_proxy(settings: &Value, restricted: bool) {
    let proxy = json!({"address": "127.0.0.1:443", "protocol": {"type": "socks"}, "transport": "quic", "quic_settings": settings});
    let group_configs = compiler::Groups::from_ready_client(
        "proxy",
        crate::config::test_support::client(
            serde_json::from_value::<ClientConfig>(proxy.clone()).unwrap(),
        ),
    );
    let fixture = Fixture {
        clients: group_configs,
        ..Default::default()
    };
    let direct = json!({"protocol":{"type":"direct"}});
    for hop in [
        proxy.clone(),
        json!("proxy"),
        json!({"pool":["proxy",proxy]}),
    ] {
        check_chain(json!([hop]), &fixture, false);
        check_chain(json!([direct, hop]), &fixture, restricted);
    }
}

fn check_chain(chain: Value, fixture: &Fixture, rejected: bool) {
    let bindings = fixture.bindings();
    let parsed = serde_json::from_value(chain.clone()).unwrap();
    let result = bindings.compile(parsed);
    check_rejection(result, rejected, &chain);
    let spec: DnsServerSpec = serde_json::from_value(json!({
        "url": "https://1.1.1.1/dns-query", "client_chain": {"chain": chain}
    }))
    .unwrap();
    let mut remaining = MAX_DNS_CLIENT_NODES;
    let result = expand_dns_specs(&[spec], &bindings, &HashSet::new(), &mut remaining);
    check_rejection(result, rejected, &chain);
}
fn check_rejection<T>(result: std::io::Result<T>, rejected: bool, chain: &Value) {
    assert_eq!(result.is_err(), rejected, "{chain}");
    if let Err(error) = result {
        assert!(error.to_string().contains("QUIC key_exchange_groups"));
    }
}
