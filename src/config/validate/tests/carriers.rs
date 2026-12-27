use super::*;

#[test]
fn invalid_xhttp_capacity_in_a_udp_pool_is_rejected_during_compilation() {
    let client = json!({"address":"unresolvable.invalid:443","protocol":{
        "type":"xhttp","mode":"packet-up","http_version":"h1","pool":{"max_h1_connections":1},
        "protocol":{"type":"socks"}
    }});
    let source = json!([{"client_group":"pool","client_proxies":["direct",client]}]);
    let configs = serde_json::from_value(source).unwrap();
    let error = create_server_configs(configs).err().unwrap();
    assert!(error.to_string().contains("at least two request lanes"));
}

#[test]
fn tls_verification_fallback_is_checked_when_wire_sni_is_disabled() {
    use serde_json::json;

    for protocol in [
        json!({"type":"tls","sni_hostname":null,"protocol":{"type":"socks"}}),
        json!({"type":"websocket","protocol":{"type":"tls","protocol":{"type":"socks"}}}),
    ] {
        let client = serde_json::from_value(json!({
            "address":"invalid/name:443","protocol":protocol
        }))
        .unwrap();
        let result =
            resolve_client_config(client, None, &NamedPems::default(), GlobalLimits::default());
        assert!(result.is_err(), "{protocol}");
    }
}

#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[test]
fn wireguard_carriers_require_udp_in_a_final_alternative() {
    use serde_json::json;

    let socks = json!({"address":"192.0.2.1:1080","protocol":{"type":"socks"}});
    let vless = json!({"address":"192.0.2.2:443","protocol":blazecore_test_support::test_fixture::vless_protocol()});
    for (carrier, expected) in [
        (json!([socks, {"pool":[socks,vless]}]), true),
        (json!([vless, socks]), false),
    ] {
        let mut client = crate::wireguard::test_support::client(51820);
        client["client_chains"][0]["protocol"]["peer_client_chain"] = carrier.clone();
        let mut server = crate::wireguard::test_support::server(51820);
        server.as_object_mut().unwrap().remove("address");
        server["protocol"]["peers"][0]["endpoint"] = json!("192.0.2.3:51820");
        server["protocol"]["peers"][0]["persistent_keepalive"] = json!(25);
        server["protocol"]["peer_client_chain"] = carrier;
        for config in [client, server] {
            check_carrier(config, expected);
        }
    }
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn check_carrier(config: serde_json::Value, expected: bool) {
    let parsed = serde_json::from_value(json!([config])).unwrap();
    let result = create_server_configs(parsed);
    if expected {
        result.unwrap();
    } else {
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("WireGuard peer_client_chain does not support UDP")
        );
    }
}

#[test]
#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn review_nested_carrier_validation_visits_each_client_once() {
    for depth in [4, 8] {
        let client = nested_client(depth);
        let chain: ClientChain = serde_json::from_value(json!([client])).unwrap();
        CLIENT_VALIDATIONS.set(0);
        Fixture::default().bindings().compile(chain).unwrap();
        assert_eq!(CLIENT_VALIDATIONS.get(), usize::from(depth) * 2 - 1);
        CLIENT_VALIDATIONS.set(0);
        let configs = json!([{"client_group":"nested","client_chains":[client]}]);
        create_server_configs(serde_json::from_value(configs).unwrap()).unwrap();
        assert!(CLIENT_VALIDATIONS.get() <= usize::from(depth) * 4 + 10);
    }
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn nested_client(depth: u8) -> serde_json::Value {
    let mut nested = None;
    for index in 0..depth {
        let mut client = wireguard_client(index);
        if let Some(nested) = nested {
            client["protocol"]["peer_client_chain"] = json!([
                nested,
                {"address":"192.0.2.99:443", "protocol":{
                    "type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"
                }}
            ]);
        }
        nested = Some(client);
    }
    nested.unwrap()
}
#[cfg(all(any(unix, windows), feature = "wireguard"))]
fn wireguard_client(index: u8) -> serde_json::Value {
    use base64::Engine;
    use serde_json::json;

    let key = |byte| base64::engine::general_purpose::STANDARD.encode([byte; 32]);
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([99; 32]));
    json!({
        "address":format!("192.0.2.{}:51820", index + 1),
        "protocol":{
            "type":"wireguard", "private_key":key(index + 1),
            "public_key":base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
            "addresses":["10.77.0.2/32"], "mtu":1280
        }
    })
}
