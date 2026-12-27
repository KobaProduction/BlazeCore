use super::*;
use serde_json::{Value, json};
fn check(value: &Value) -> stdio::Result<ValidatedConfigs> {
    validate(&serde_json::to_string(value).unwrap())
}
fn check_invalid_fields(valid: &Value) {
    for (field, value) in [
        ("listen", json!("0.0.0.0:0")),
        ("peer_client_chain", json!([])),
        ("peer_client_chain", json!("missing-group")),
        (
            "peer_client_chain",
            json!([{"protocol": {"type": "wireguard", "endpoint": "missing"}}]),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[1]["client_chains"][0]["protocol"][field] = value;
        assert!(check(&invalid).is_err(), "accepted {field}");
    }
}
fn check_bindings(valid: &Value) {
    let mut bound = valid.clone();
    bound[1]["client_chains"][0]["bind_interface"] = json!("lo");
    assert!(check(&bound).is_err());
    let mut missing_peer = valid.clone();
    missing_peer[1]["client_chains"][0]
        .as_object_mut()
        .unwrap()
        .remove("address");
    assert!(check(&missing_peer).is_err());
}
fn nested_chain(base: &Value) -> Value {
    let mut nested = base.clone();
    let mut carrier = base[1].clone();
    carrier["client_group"] = json!("carrier");
    carrier["client_chains"][0]["address"] = json!("127.0.0.1:51821");
    nested.as_array_mut().unwrap().push(carrier);
    nested[1]["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    nested[1]["client_chains"][0]["protocol"]["peer_client_chain"] = json!("carrier");
    nested.as_array_mut().unwrap().reverse();
    nested
}
fn check_order(base: &Value) {
    let mut nested = nested_chain(base);
    let sorted = check(&nested).unwrap();
    assert_eq!(
        sorted.wireguard_endpoints[0].peers[0].endpoint.as_deref(),
        Some("127.0.0.1:51821")
    );
    assert_eq!(
        sorted.wireguard_endpoints[1].peers[0].endpoint.as_deref(),
        Some("127.0.0.1:51820")
    );
    nested[2]["client_chains"][0]["protocol"]["mtu"] = json!(1408);
    assert!(check(&nested).err().unwrap().to_string().contains("MTU"));
}
fn cycle_chain(group: &str) -> Value {
    json!([
        group,
        {"address": "127.0.0.1:443", "protocol": blazecore_test_support::test_fixture::vless_protocol()},
    ])
}
fn assert_cycle(cyclic: &Value) {
    assert!(
        check(cyclic)
            .err()
            .unwrap()
            .to_string()
            .contains("Circular dependency")
    );
}
fn check_cycles(valid: &Value, base: &Value, direct: &Value) {
    let mut cyclic = valid.clone();
    cyclic[1]["client_chains"][0]["protocol"]["peer_client_chain"] = cycle_chain("client");
    assert_cycle(&cyclic);
    let mut carrier = base[1].clone();
    carrier["client_group"] = json!("carrier");
    carrier["client_chains"][0]["protocol"]["peer_client_chain"] = cycle_chain("client");
    cyclic.as_array_mut().unwrap().push(carrier);
    cyclic[1]["client_chains"][0]["protocol"]["peer_client_chain"] = cycle_chain("carrier");
    assert_cycle(&cyclic);
    cyclic[1]["client_chains"][0]["protocol"]["peer_client_chain"][0] =
        json!({"pool": [direct, "carrier"]});
    assert_cycle(&cyclic);
}
#[test]
fn wireguard_outer_chain_validation_and_roundtrip() {
    let base: serde_json::Value = serde_json::from_str(&pair_config(51820)).unwrap();
    let direct = json!({"protocol": {"type": "direct"}});
    let mut valid = base.clone();
    valid[1]["client_chains"][0]["protocol"]["peer_client_chain"] = json!([direct]);
    check(&valid).unwrap();
    let raw: Vec<crate::config::Config> =
        serde_json::from_str(&serde_json::to_string(&valid).unwrap()).unwrap();
    validate(&serde_json::to_string(&raw).unwrap()).unwrap();
    check_invalid_fields(&valid);
    check_bindings(&valid);
    check_order(&base);
    check_cycles(&valid, &base, &direct);
    valid[1]["client_chains"][0]["protocol"]["peer_client_chain"] = json!("outer");
    valid
        .as_array_mut()
        .unwrap()
        .push(json!({"client_group": "outer", "client_chains": [direct]}));
    check(&valid).unwrap();
}

fn reject_protocol(protocol: &Value) {
    let mut raw: serde_json::Value = serde_json::from_str(&pair_config(51820)).unwrap();
    raw[1]["client_chains"][0]["protocol"]["peer_client_chain"] =
        json!([{"address": "unresolvable.invalid:9", "protocol": protocol}]);
    let error = validate_native(&raw).err().unwrap();
    assert!(
        error.to_string().contains("does not support UDP"),
        "{error}"
    );
}
async fn reject_prepared(protocol: Value, resources: &Arc<ResourceScope>) {
    let mut configs = validate(&pair_config(51820)).unwrap();
    configs.wireguard_endpoints[CLIENT].peer_client_chain = Some(
        crate::config::test_support::from_json(json!([
            {"address": "127.0.0.1:9", "protocol": protocol}
        ]))
        .unwrap(),
    );
    let error = Prepared::new(&mut configs, resources).await.err().unwrap();
    assert!(
        error.to_string().contains("does not support UDP"),
        "{error}"
    );
}
async fn check_mixed_pool(resources: &Arc<ResourceScope>) {
    let mut configs = validate(&pair_config(51820)).unwrap();
    configs.wireguard_endpoints[CLIENT].peer_client_chain = Some(
crate::config::test_support::from_json(json!([
{"address":"127.0.0.1:9","protocol":{"type":"socks"}},
{"pool":[
{"address":"127.0.0.1:10","protocol":{"type":"socks"}},
{"address":"127.0.0.1:11","protocol":{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}}
]}
])).unwrap(),
    );
    Prepared::new(&mut configs, resources).await.unwrap();
}
#[tokio::test]
async fn wireguard_outer_chain_requires_udp_before_starting() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for protocol in [
        json!({"type": "socks"}),
        json!({"type": "trojan", "password": "test"}),
        json!({
            "type": "vless",
            "user_id": "b85798ef-e9dc-46a4-9a87-8da4499d36d0",
            "udp_enabled": false
        }),
    ] {
        reject_protocol(&protocol);
        reject_prepared(protocol, &resources).await;
    }
    check_mixed_pool(&resources).await;
}

fn nested_pair(
    carrier_port: &std::net::UdpSocket,
    inner_port: &std::net::UdpSocket,
) -> ValidatedConfigs {
    let mut carrier: Vec<Value> =
        serde_json::from_str(&pair_config(carrier_port.local_addr().unwrap().port())).unwrap();
    carrier[1]["client_group"] = json!("carrier-client");
    carrier[2]["rules"][0]["client_chain"] = json!("carrier-client");
    let mut inner: Vec<Value> =
        serde_json::from_str(&pair_config(inner_port.local_addr().unwrap().port())).unwrap();
    inner[1]["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    inner[1]["client_chains"][0]["protocol"]["peer_client_chain"] = json!("carrier-client");
    inner.extend(carrier);
    validate(&serde_json::to_string(&inner).unwrap()).unwrap()
}
fn find_client<'a>(prepared: &'a Prepared, socket: &std::net::UdpSocket) -> &'a PreparedEndpoint {
    let port = socket.local_addr().unwrap().port();
    prepared
        .endpoints
        .iter()
        .find(|endpoint| endpoint.config.peers[0].endpoint == Some(format!("127.0.0.1:{port}")))
        .unwrap()
}
pub(super) async fn nested_reload(resources: &Arc<ResourceScope>) {
    let carrier_port = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let inner_port = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let mut configs = nested_pair(&carrier_port, &inner_port);
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let client = find_client(&prepared, &inner_port);
    let carrier = find_client(&prepared, &carrier_port);
    assert!(Arc::strong_count(&carrier.connector) > 1);
    drop((carrier_port, inner_port));
    let mut running = Running::default();
    for _ in 0..2 {
        prepared
            .start(&mut DnsRegistry::new(resources), &mut running)
            .await
            .unwrap();
        echo_both(client.connector.as_ref()).await;
        running.stop().await;
        assert!(client.connector.handle().is_err());
    }
}

fn extra_server(configs: &ValidatedConfigs, second: SocketAddr) -> WireguardDeviceConfig {
    let mut other_server = configs.wireguard_endpoints[SERVER].clone();
    other_server.id = "other-server".into();
    other_server.private_key = crate::config::wireguard::WireguardKey([44; 32]);
    other_server.listen = Some(second);
    other_server.inbound.as_mut().unwrap().rules = crate::config::test_support::from_json_str(
        r#"[{"masks":"198.18.0.2/32","action":"allow","override_address":"127.0.0.1:0"}]"#,
    )
    .unwrap();
    for rule in other_server.inbound.as_mut().unwrap().rules.iter_mut() {
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
    }
    other_server
}
fn add_peer(configs: &mut ValidatedConfigs, second: SocketAddr) {
    let other_server = extra_server(configs, second);
    let client = &mut configs.wireguard_endpoints[CLIENT];
    client.peer_client_chain = Some(crate::config::ResolvedClientChain::default());
    client.peers[0].allowed_ips = vec!["127.0.0.1/32".into()];
    let mut other_peer = client.peers[0].clone();
    other_peer.public_key = serde_json::from_value(serde_json::json!(public(44))).unwrap();
    other_peer.endpoint = Some(format!("127.0.0.1:{}", second.port()));
    other_peer.allowed_ips = vec!["198.18.0.2/32".into()];
    client.peers.push(other_peer);
    configs.wireguard_endpoints.push(other_server);
}
async fn echo_peers(prepared: &Prepared) {
    let (tcp, udp, _servers) = echo_servers(false).await;
    let second_ip = "198.18.0.2".parse().unwrap();
    let connector = prepared.endpoints[CLIENT].connector.as_ref();
    tokio::join!(
        check_echo(connector, tcp, udp),
        check_echo(
            connector,
            SocketAddr::new(second_ip, tcp.port()),
            SocketAddr::new(second_ip, udp.port())
        ),
    );
}
#[tokio::test]
async fn wireguard_detoured_endpoint_keeps_encrypted_peers_separate() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(15), async {
        let first = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let second = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let mut configs = validate(&pair_config(first.local_addr().unwrap().port())).unwrap();
        add_peer(&mut configs, second.local_addr().unwrap());
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop((first, second));
        let mut running = start_prepared(&prepared, &resources).await;
        echo_peers(&prepared).await;
        running.stop().await;
    })
    .await
    .unwrap();
}
