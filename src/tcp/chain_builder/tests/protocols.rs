use super::*;
use serde_json::{Value, json};

#[test]
fn sudoku_mask_placement_is_checked_in_every_chain_hop_and_pool() {
    let resources = crate::resources::test_support::new_scope(Default::default());

    let mask = json!({"type":"sudoku_mask","protocol":{"type":"socks"}});
    for (protocol, valid) in [
        (mask.clone(), true),
        (json!({"type":"tls","protocol":mask}), false),
    ] {
        let config: ResolvedClientConfig = crate::config::test_support::from_json(json!({
            "address":"localhost:1080","protocol":protocol
        }))
        .unwrap();
        for hop in [
            ResolvedClientHop::Single(config.clone()),
            pool(vec![socks_config(1081), config]),
        ] {
            check_placement(hop, valid, &resources);
        }
    }
}
fn check_placement(hop: ResolvedClientHop, valid: bool, resources: &Arc<ResourceScope>) {
    for index in 0..=1 {
        let mut hops = Vec::new();
        if index == 1 {
            hops.push(ResolvedClientHop::Single(direct_config()));
        }
        hops.push(hop.clone());
        let result =
            try_build_client_proxy_chain(OneOrSome::Some(hops), mock_resolver(), resources);
        assert_eq!(result.is_ok(), valid);
        if let Err(error) = result {
            assert!(
                error.to_string().contains("outermost protocol layer"),
                "{error}"
            );
        }
    }
}

const UDP_CASES: [(&str, bool); 12] = [
    (r#"{"type":"direct"}"#, true),
    (r#"{"type":"socks"}"#, false),
    (
        r#"{"type":"xhttp","mode":"stream-one","protocol":{"type":"socks"}}"#,
        false,
    ),
    (
        r#"{"type":"xhttp","mode":"stream-one","protocol":{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}}"#,
        true,
    ),
    (r#"{"type":"trojan","password":"test"}"#, false),
    (r#"{"type":"trojan","password":"test","h2mux":{}}"#, true),
    (r#"{"type":"anytls","password":"test"}"#, true),
    (
        r#"{"type":"anytls","password":"test","udp_enabled":false}"#,
        false,
    ),
    (
        r#"{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","udp_enabled":false,"h2mux":{}}"#,
        true,
    ),
    (
        r#"{"type":"tls","vision":true,"protocol":{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","udp_enabled":false,"h2mux":{}}}"#,
        false,
    ),
    (
        r#"{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","udp_enabled":false}"#,
        false,
    ),
    (
        r#"{"type":"websocket","protocol":{"type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}}"#,
        true,
    ),
];
#[test]
fn udp_capability_matches_wrappers_pools_and_runtime_handlers() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for (protocol, expected) in UDP_CASES {
        let config: ResolvedClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "address":"unresolvable.invalid:443",
                "protocol":serde_json::from_str::<serde_json::Value>(protocol).unwrap()
            }))
            .unwrap();
        check_runtime(&config, expected, &resources, protocol);
        let pool = ResolvedClientChain {
            hops: OneOrSome::One(pool(vec![socks_config(1080), config])),
        };
        assert_eq!(
            crate::config::composition::supports_udp(&pool.hops).unwrap(),
            expected
        );
    }
}

fn check_runtime(
    config: &ResolvedClientConfig,
    expected: bool,
    resources: &Arc<ResourceScope>,
    protocol: &str,
) {
    let chain = ResolvedClientChain {
        hops: OneOrSome::One(ResolvedClientHop::Single(config.clone())),
    };
    assert_eq!(
        crate::config::composition::supports_udp(&chain.hops).unwrap(),
        expected
    );
    if !config.protocol.is_direct() {
        check_proxy(config, expected, resources, protocol);
    }
    let runtime = try_build_client_proxy_chain(chain.hops, mock_resolver(), resources).unwrap();
    assert_eq!(runtime.supports_udp(), expected);
}
fn check_proxy(
    config: &ResolvedClientConfig,
    expected: bool,
    resources: &Arc<ResourceScope>,
    protocol: &str,
) {
    let proxy = crate::tcp::proxy_connector_impl::create_proxy_connector(
        config.clone(),
        mock_resolver(),
        resources,
    )
    .unwrap()
    .unwrap();
    assert_eq!(proxy.supports_udp(), expected, "{protocol}");
}

#[test]
fn native_quic_udp_relay_modes_share_the_resolved_capability() {
    for protocol in [
        json!({"type":"hysteria2","password":"test"}),
        json!({"type":"tuic","uuid":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","password":"test"}),
        json!({"type":"tuic","uuid":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","password":"test","udp_relay_mode":"quic"}),
    ] {
        for expected in [false, true] {
            check_quic(protocol.clone(), expected);
        }
    }
}
fn check_quic(mut protocol: Value, expected: bool) {
    protocol["udp_enabled"] = json!(expected);
    let config: ResolvedClientConfig = crate::config::test_support::from_json(json!({
        "address":"unresolvable.invalid:443", "transport":"quic", "protocol":protocol
    }))
    .unwrap();
    assert_eq!(config.protocol.supports_udp(), expected, "{protocol}");
    let hops = OneOrSome::One(ResolvedClientHop::Single(config));
    assert_eq!(
        crate::config::composition::supports_udp(&hops).unwrap(),
        expected
    );
}

#[test]
fn quic_allowlists_fail_before_ignored_transport_construction() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for groups in [None, Some("X25519MLKEM768"), Some("X25519")] {
        let quic = groups.map_or_else(
            || serde_json::json!({}),
            |group| serde_json::json!({"key_exchange_groups":[group]}),
        );
        check_direct(&quic, groups.is_some(), &resources);
        check_subsequent(&quic, groups.is_some(), &resources);
    }
}
fn check_direct(quic: &Value, rejected: bool, resources: &Arc<ResourceScope>) {
    let direct: ResolvedClientConfig = crate::config::test_support::from_json(serde_json::json!({
        "protocol":{"type":"direct"},"transport":"quic","quic_settings":quic
    }))
    .unwrap();
    assert_eq!(
        SocketConnectorImpl::from_config(&direct, None, resources).is_err(),
        rejected
    );
    let direct_chain = OneOrSome::One(ResolvedClientHop::Single(direct));
    assert_eq!(
        try_build_client_proxy_chain(direct_chain, mock_resolver(), resources).is_err(),
        rejected
    );
}
fn check_subsequent(quic: &Value, rejected: bool, resources: &Arc<ResourceScope>) {
    let proxy: ResolvedClientConfig = crate::config::test_support::from_json(serde_json::json!({
        "address":"127.0.0.1:443","protocol":{"type":"socks"},
        "transport":"quic","quic_settings":quic
    }))
    .unwrap();
    for hop in [
        ResolvedClientHop::Single(proxy.clone()),
        pool(vec![socks_config(1080), proxy]),
    ] {
        let chain = OneOrSome::Some(vec![ResolvedClientHop::Single(direct_config()), hop]);
        let result = try_build_client_proxy_chain(chain, mock_resolver(), resources);
        assert_eq!(result.is_err(), rejected);
        if let Err(error) = result {
            assert!(error.to_string().contains("QUIC key_exchange_groups"));
        }
    }
}

fn native_download() -> ResolvedClientConfig {
    crate::config::test_support::from_json(serde_json::json!({
        "address": "127.0.0.1:443",
        "protocol": {
            "type": "xhttp", "http_version": "h1", "mode": "packet-up",
            "download_settings": {"address": "127.0.0.1:444", "tcp_settings": {}},
            "protocol": {"type": "socks"}
        }
    }))
    .unwrap()
}
#[test]
fn xhttp_native_download_is_first_hop_only_for_flat_and_composed_builders() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = native_download();
    assert!(crate::xhttp::connector::download_needs_native_socket(
        &config
    ));
    for hop in [
        ResolvedClientHop::Single(config.clone()),
        pool(vec![config, socks_config(1080)]),
    ] {
        check_download(hop, &resources);
    }
}
fn check_download(hop: ResolvedClientHop, resources: &Arc<ResourceScope>) {
    try_build_client_proxy_chain(OneOrSome::One(hop.clone()), mock_resolver(), resources).unwrap();
    let error = try_build_client_proxy_chain(
        OneOrSome::Some(vec![ResolvedClientHop::Single(direct_config()), hop]),
        mock_resolver(),
        resources,
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "XHTTP download transport or socket overrides are only supported at hop 0"
    );
}
