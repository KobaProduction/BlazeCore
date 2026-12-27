use super::*;
use serde_json::{Value, json};
fn check_socket(client: &mut PreparedEndpoint, local: SocketAddr) {
    let ipv6: SocketAddr = "[::1]:51820".parse().unwrap();
    let ipv4: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    assert!(client.config.listen.is_none());
    client.peers[0].endpoints = vec![ipv6, ipv4];
    assert_eq!(
        client.peers_for_socket(None).unwrap()[0].endpoint,
        Some(ipv6)
    );
    assert_eq!(
        client.peers_for_socket(Some(local)).unwrap()[0].endpoint,
        Some(ipv4)
    );
    assert_eq!(client.peers[0].endpoints, vec![ipv6, ipv4]);
    client.peers[0].endpoints = vec![ipv6];
    assert_eq!(
        client.peers_for_socket(Some(local)).unwrap_err().kind(),
        stdio::ErrorKind::AddrNotAvailable,
    );
}
fn check_server(server: &PreparedEndpoint, local: SocketAddr) {
    assert!(
        server.peers_for_socket(Some(local)).unwrap()[0]
            .endpoint
            .is_none()
    );
}
#[tokio::test]
async fn wireguard_ipv4_fallback_selects_a_compatible_resolved_peer() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut configs = validate(&pair_config(51820)).unwrap();
    let mut prepared = Prepared::new(&mut configs, &resources).await.unwrap();
    let (udp, released, local) = io::Factory::new(
        Some("0.0.0.0:0".parse().unwrap()),
        None,
        Arc::default(),
        &EgressSockets::Standalone,
    )
    .unwrap();
    assert!(local.is_ipv4());
    check_socket(&mut prepared.endpoints[CLIENT], local);
    check_server(&prepared.endpoints[SERVER], local);
    drop(udp);
    released.await.unwrap();
}

#[test]
fn wireguard_bind_validates_peer_address_families() {
    let mut configs = validate(&pair_config(51820)).unwrap();
    let client = &mut configs.wireguard_endpoints[CLIENT];
    for (listen, endpoint, compatible) in [
        ("0.0.0.0:0", "[::1]:51820", false),
        ("[::1]:0", "127.0.0.1:51820", false),
        ("[::1]:0", "[::ffff:127.0.0.1]:51820", false),
        ("[::ffff:127.0.0.1]:0", "[::ffff:127.0.0.1]:51820", true),
        ("[::ffff:127.0.0.1]:0", "[::1]:51820", false),
        ("[::]:0", "[::1]:51820", true),
        ("[::]:0", "127.0.0.1:51820", true),
    ] {
        client.listen = Some(listen.parse().unwrap());
        client.peers[0].endpoint = Some(endpoint.into());
        assert_eq!(
            client.validate().is_ok(),
            compatible,
            "listen: {listen}, endpoint: {endpoint}"
        );
    }
}

fn duplicate_client() -> ValidatedConfigs {
    let mut raw: Value = serde_json::from_str(&pair_config(10001)).unwrap();
    let mut duplicate = raw[1].clone();
    duplicate["client_group"] = json!("copy");
    raw[2]["rules"][0]["client_chain"] = json!([{"pool": [
        "client", "copy", raw[1]["client_chains"][0],
    ]}]);
    raw.as_array_mut().unwrap().push(duplicate);
    validate(&raw.to_string()).unwrap()
}
fn shared_connector(
    configs: &mut ValidatedConfigs,
    expected: &Arc<dyn SocketConnector>,
) -> Arc<dyn SocketConnector> {
    let mut first = None;
    let mut references = 0;
    configs
        .visit_clients(&mut |client| {
            if let crate::config::ResolvedClientProxyConfig::Wireguard(reference) = &client.protocol
            {
                assert!(Arc::ptr_eq(reference.connector.as_ref().unwrap(), expected));
                references += 1;
                first = reference.connector.clone();
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(references, 3);
    first.unwrap()
}
#[tokio::test]
async fn wireguard_copied_clients_share_a_connector_only_within_their_generation() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut configs = duplicate_client();
    let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
    assert_eq!(prepared.endpoints.len(), 2);
    let expected: Arc<dyn SocketConnector> = prepared.endpoints[CLIENT].connector.clone();
    let connector = shared_connector(&mut configs, &expected);
    let next = Prepared::new(&mut configs, &resources).await.unwrap();
    let next_connector: Arc<dyn SocketConnector> = next.endpoints[CLIENT].connector.clone();
    assert!(!Arc::ptr_eq(&expected, &next_connector));
    let chain = crate::client_proxy_chain::ClientProxyChain::new(
        vec![crate::client_proxy_chain::InitialHopEntry::Wireguard(
            connector,
        )],
        vec![],
    );
    assert!(!chain.is_direct_only());
}

fn invalid_fields() -> [(&'static str, Value); 11] {
    [
        ("/0/protocol/mtu", json!(9000)),
        ("/0/protocol/addresses", json!([])),
        ("/0/protocol/addresses", json!(["255.255.255.255/32"])),
        ("/0/protocol/addresses", json!(["::ffff:10.77.0.9/128"])),
        ("/0/protocol/peers/0/allowed_ips", json!([])),
        ("/0/protocol/peers/0/public_key", json!(public(41))),
        ("/0/rules", json!([])),
        ("/0/rules", Value::Null),
        ("/1/client_chains/0/address", json!("127.0.0.1:0")),
        ("/1/client_chains/0/protocol/addresses", json!([])),
        ("/1/client_chains/0/protocol/allowed_ips", json!([])),
    ]
}
fn reject_field(base: &str, pointer: &str, value: Value) {
    let mut invalid: Value = serde_json::from_str(base).unwrap();
    if pointer.ends_with("/mtu") {
        invalid[0]["protocol"]["mtu"] = value;
    } else {
        *invalid.pointer_mut(pointer).unwrap() = value;
    }
    assert!(
        validate(&serde_json::to_string(&invalid).unwrap()).is_err(),
        "accepted invalid WireGuard config at {pointer}"
    );
}
#[test]
fn wireguard_validation_rejects_unsafe_or_ambiguous_configs() {
    let base = pair_config(10001);
    for (pointer, value) in invalid_fields() {
        reject_field(&base, pointer, value)
    }
    let mut missing_rules: Value = serde_json::from_str(&base).unwrap();
    missing_rules[0].as_object_mut().unwrap().remove("rules");
    assert!(validate(&serde_json::to_string(&missing_rules).unwrap()).is_err());
    let configs = serde_json::from_str::<Vec<crate::config::Config>>(&base).unwrap();
    validate(&serde_json::to_string(&configs).unwrap()).unwrap();
    assert!(!format!("{configs:?}").contains(&key(41)));
}
#[test]
fn wireguard_rejects_non_contributory_peer_keys() {
    let mut low_order = [0; 32];
    low_order[0] = 1;
    let mut minus_one = [0xff; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    for bytes in [[0; 32], low_order, minus_one] {
        let mut configs = validate(&pair_config(51820)).unwrap();
        let endpoint = &mut configs.wireguard_endpoints[CLIENT];
        endpoint.peers[0].public_key = crate::config::wireguard::WireguardKey(bytes);
        for psk in [Some(crate::config::wireguard::WireguardKey([7; 32])), None] {
            endpoint.peers[0].pre_shared_key = psk;
            let error = endpoint.validate().unwrap_err().to_string();
            assert!(error.contains("non-contributory"));
            assert!(!error.contains(&STANDARD.encode(bytes)));
        }
    }
}

fn dns(url: &str, extra: Value) -> Value {
    let mut records: Value = serde_json::from_str(&pair_config(10001)).unwrap();
    let mut server = json!({"url": url, "client_chain": "client"});
    server
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    records.as_array_mut().unwrap().push(json!({
        "dns_group": "tunnel",
        "dns_servers": [server]
    }));
    records
}
fn check_dns_transports() {
    for url in [
        "tcp://1.1.1.1",
        "tls://1.1.1.1",
        "https://1.1.1.1/dns-query",
    ] {
        validate_native(&dns(url, json!({"server_name": "dns.example"}))).unwrap();
    }
    for url in [
        "udp://1.1.1.1",
        "h3://1.1.1.1/dns-query",
        "https://dns.example/dns-query",
    ] {
        assert!(
            validate_native(&dns(url, json!({}))).is_err(),
            "accepted {url}"
        );
    }
}
fn check_bootstrap() {
    assert!(
        validate_native(&dns(
            "tcp://1.1.1.1",
            json!({
                "bootstrap_url": "udp://8.8.8.8"
            })
        ))
        .is_err()
    );
    let mut dependent = dns("tcp://1.1.1.1", json!({}));
    dependent.as_array_mut().unwrap().push(json!({
        "dns_group": "dependent",
        "dns_servers": [{"url": "https://dns.example/dns-query", "bootstrap_url": "tunnel"}]
    }));
    assert!(validate_native(&dependent).is_err());
}
fn validate_examples() {
    for example in [
        include_str!("../../../examples/wireguard_client.json"),
        include_str!("../../../examples/wireguard_server.json"),
        include_str!("../../../examples/wireguard_outer_chain.json"),
        include_str!("../../../examples/wireguard_proxied_server.json"),
    ] {
        crate::config::create_server_configs(crate::config::load_config_str(example).unwrap())
            .unwrap();
    }
}
#[test]
fn wireguard_dns_and_chain_constraints() {
    check_dns_transports();
    check_bootstrap();
    let base: Value = serde_json::from_str(&pair_config(10001)).unwrap();
    let mut raw = base.clone();
    raw[2]["rules"][0]["client_chain"] = json!([
        {"address": "127.0.0.1:1081", "protocol": {"type": "socks"}}, "client",
    ]);
    let error = validate_native(&raw).err().unwrap();
    assert!(error.to_string().contains("hop 0"), "{error}");
    let client_protocol = raw[1]["client_chains"][0]["protocol"].clone();
    raw[2]["rules"][0]["client_chain"] = json!([{
        "address": "127.0.0.1:443", "protocol": {"type": "tls", "protocol": client_protocol},
    }]);
    assert!(validate_native(&raw).is_err());
    let invalid: Value =
        serde_json::from_str(&base.to_string().replace("10.77.0.1/32", "invalid CIDR")).unwrap();
    assert!(validate_native(&invalid).is_err());
    validate_examples();
}
#[test]
fn wireguard_rejects_duplicate_peers_and_cross_peer_route_overlaps() {
    let configs = validate(&pair_config(10001)).unwrap();
    let mut server = configs.wireguard_endpoints[SERVER].clone();
    server.peers.push(server.peers[0].clone());
    assert!(server.validate().is_err());
    server.peers[1].public_key = serde_json::from_value(serde_json::json!(public(44))).unwrap();
    assert!(server.validate().is_err());
    server.peers[1].allowed_ips = vec!["10.77.0.0/24".into()];
    assert!(server.validate().is_err());
    server.peers[1].allowed_ips = vec!["10.77.0.3/32".into()];
    server.validate().unwrap();
}
