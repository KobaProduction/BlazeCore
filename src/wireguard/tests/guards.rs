use super::*;
use serde_json::{Value, json};
fn guard_config(tun_address: Option<&str>) -> Value {
    let tun_endpoint = tun_address.is_some();
    let mut raw: serde_json::Value = serde_json::from_str(&pair_config(51820)).unwrap();
    raw[1]["client_chains"][0]["address"] = json!("localhost:51820");
    raw.as_array_mut().unwrap().push(json!({
        "dns_group":"fake", "dns_servers":"system",
        "fake_ip":{"ipv4_range":if tun_endpoint { "198.18.0.0/15" } else { "127.0.0.0/8" }}
    }));
    if let Some(address) = tun_address {
        raw.as_array_mut()
            .unwrap()
            .push(json!({"device_name":"unused", "address":address}));
    }
    raw
}
async fn check_peer(raw: &mut Value, resources: &Arc<ResourceScope>) {
    let mut configs = validate(&raw.to_string()).unwrap();
    assert_eq!(
        Prepared::new(&mut configs, resources)
            .await
            .err()
            .unwrap()
            .kind(),
        stdio::ErrorKind::InvalidData
    );

    raw[1]["client_chains"][0]["address"] = json!("127.0.0.1:51820");
    assert!(validate(&raw.to_string()).is_err());
}
async fn check_proxy(raw: &mut Value, resources: &Arc<ResourceScope>) {
    raw[1]["client_chains"][0]["address"] = json!("192.0.2.1:51820");
    raw[1]["client_chains"][0]["protocol"]["peer_client_chain"] = json!([{
        "address":"localhost:443", "protocol":{"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}
    }]);
    let mut configs = validate(&raw.to_string()).unwrap();
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let endpoint = &prepared.endpoints[CLIENT];
    let chain = endpoint.build_outer_chain().unwrap().unwrap();
    let target = NetLocation::from_str("192.0.2.1:51820", None).unwrap();
    let error = chain
        .connect_udp_bidirectional(&endpoint.outer_resolver, target.into())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("synthetic address"), "{error}");
}
async fn check_inherited(
    candidate: &mut Value,
    inherited: &[IpNetwork],
    resources: &Arc<ResourceScope>,
) {
    use stdio::ErrorKind::{InvalidData, InvalidInput};
    assert_forbidden(candidate, inherited, resources, InvalidData).await;
    candidate[1]["client_chains"][0]["address"] = json!("127.0.0.1:51820");
    assert_forbidden(candidate, inherited, resources, InvalidInput).await;
    candidate[1]["client_chains"][0]["address"] = json!("192.0.2.1:51820");
    check_resolver(candidate, inherited, resources).await;
    candidate[1]["client_chains"][0]["protocol"]["peer_client_chain"][0]["address"] =
        json!("127.0.0.1:443");
    assert_forbidden(candidate, inherited, resources, InvalidInput).await;
}
async fn assert_forbidden(
    candidate: &Value,
    inherited: &[IpNetwork],
    resources: &Arc<ResourceScope>,
    expected: stdio::ErrorKind,
) {
    let mut configs = validate(&candidate.to_string()).unwrap();
    let error = Prepared::with_forbidden(&mut configs, inherited, resources)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), expected);
    if expected == stdio::ErrorKind::InvalidData {
        assert!(
            error
                .get_ref()
                .is_some_and(|cause| cause.is::<crate::dns::SyntheticDnsAnswer>())
        );
    }
}
async fn check_resolver(
    candidate: &Value,
    inherited: &[IpNetwork],
    resources: &Arc<ResourceScope>,
) {
    let mut configs = validate(&candidate.to_string()).unwrap();
    let prepared = Prepared::with_forbidden(&mut configs, inherited, resources)
        .await
        .unwrap();
    assert!(
        prepared.endpoints[CLIENT]
            .outer_resolver
            .resolve_location(&NetLocation::from_str("localhost:443", None).unwrap())
            .await
            .is_err()
    );
}
async fn check_active_tun(mut raw: Value, tun_endpoint: bool, resources: &Arc<ResourceScope>) {
    if tun_endpoint {
        // Disabling Fake-IP does not make the active TUN address a safe bootstrap result.
        assert_forbidden(&raw, &[], resources, stdio::ErrorKind::InvalidData).await;
        check_proxy(&mut raw.clone(), resources).await;
        let tun = raw.as_array_mut().unwrap().pop().unwrap();
        assert_eq!(tun["device_name"], "unused");
    }
    let mut configs = validate(&raw.to_string()).unwrap();
    Prepared::new(&mut configs, resources).await.unwrap();
}

async fn check_disabled(mut raw: Value, tun_endpoint: bool, resources: &Arc<ResourceScope>) {
    raw[3]["fake_ip"] = false.into();
    raw[1]["client_chains"][0]["address"] = json!("localhost:51820");
    check_active_tun(raw.clone(), tun_endpoint, resources).await;
    let inherited = [if tun_endpoint {
        "127.0.0.1/32"
    } else {
        "127.0.0.0/8"
    }
    .parse()
    .unwrap()];
    check_inherited(&mut raw.clone(), &inherited, resources).await;
    raw.as_array_mut().unwrap().remove(3);
    check_inherited(&mut raw, &inherited, resources).await;
}
#[tokio::test]
async fn fake_dns_guards_wireguard_peer_and_outer_proxy_hostnames() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    // Only Unix accepts these loopback addresses as TUN interface addresses.
    let tun_addresses: &[Option<&str>] = &[
        None,
        #[cfg(unix)]
        Some("127.0.0.1"),
        #[cfg(unix)]
        Some("::ffff:127.0.0.1"),
    ];
    for &tun_address in tun_addresses {
        let mut raw = guard_config(tun_address);
        check_peer(&mut raw, &resources).await;
        check_proxy(&mut raw, &resources).await;
        check_disabled(raw, tun_address.is_some(), &resources).await;
    }
}
#[test]
fn fake_dns_rejects_unbracketed_wireguard_literals() {
    for endpoint in ["::ffff:198.18.0.5:51820", "2001:2::5:51820"] {
        let mut raw: serde_json::Value = serde_json::from_str(&pair_config(51820)).unwrap();
        raw[1]["client_chains"][0]["address"] = json!(endpoint);
        raw.as_array_mut().unwrap().push(json!({
            "dns_group":"fake", "dns_servers":"system",
            "fake_ip":{"ipv6_range":"2001:2::/48"}
        }));
        let error = validate(&raw.to_string()).err().unwrap();
        assert_eq!(error.kind(), stdio::ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("WireGuard endpoint overlaps"),
            "{error}"
        );
        raw[3]["fake_ip"] = false.into();
        validate(&raw.to_string()).unwrap();
    }
}
