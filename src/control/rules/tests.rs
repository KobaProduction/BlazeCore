use super::plans::UdpRepeatsPlan;
use super::*;
use serde_json::{Value, json};
#[test]
fn rules_project_configured_udp_repeat_hop_limit_for_both_compound_branches() {
    let strategy = DatagramStrategy::UdpInitialRepeat(
        QuicRepeatBudget::default().with_repeat_hop_limit(std::num::NonZeroU8::new(37).unwrap()),
    );
    let plan = UdpRepeatsPlan::for_profiles(UdpProfiles::Fixed(strategy)).unwrap();
    let value = serde_json::to_value(plan).unwrap();
    assert_eq!(value["quic"]["repeat_hop_limit"], 37);
    assert_eq!(value["discord"]["repeat_hop_limit"], 37);
}

#[test]
fn rules_project_bound_anti_dpi_transport_kinds() {
    let mut validated = transport_config();
    let rules = attach(&mut validated, 1, None).unwrap();
    assert_eq!(rules.len(), 10);
    let root = &rules[..5];
    assert_transports(root);
    for rule in &root[3..] {
        assert_eq!(
            rule["blazecore"],
            json!({"inbound": "entry", "scope": "root"})
        );
    }
    for (root, inherited) in root.iter().zip(&rules[5..]) {
        let mut expected = root["blazecore"].clone();
        expected["scope"] = json!("root/websocket/0");
        expected["inherited"] = json!(true);
        assert_eq!(inherited["blazecore"], expected);
    }
}
fn transport_config() -> ValidatedConfigs {
    let inbound = transport_inbound();
    let configs = serde_json::from_value(json!([
                {"clash_api_address": "127.0.0.1:0", "secret": "test"},
                {"global_settings": {"anti_dpi_profiles": {
                    "private-tcp-preset": {"strategy": "tls_record_split", "sni_split": "middle"},
                    "private-udp-preset": {"strategy": "discord_discovery_repeat"}
                }}},
                {"client_group": "dual-direct", "client_chain": "direct", "anti_dpi": {
                    "tcp": "private-tcp-preset", "udp": "private-udp-preset"
                }},
    inbound
            ]))
    .unwrap();
    crate::config::create_server_configs(configs).unwrap()
}

fn transport_inbound() -> Value {
    json!({"name": "entry", "address": "127.0.0.1:0",
    "protocol": {"type": "websocket", "targets": [{"protocol": {"type": "socks"}}]},
    "rules": [
        {"masks": "tcp.example", "anti_dpi": "private-tcp-preset"},
        {"masks": "udp.example", "anti_dpi": "private-udp-preset"},
        {"masks": "both.example", "client_chain": "dual-direct"},
        {"masks": "plain.example"},
        {"conditions": {"any_destination": true}, "action": "block"}
    ]})
}
fn assert_transports(root: &[Value]) {
    let udp_repeats = repeat_parameters();
    assert_eq!(
        root[0]["blazecore"]["anti_dpi"],
        json!({"tcp": "tls_record_split"})
    );
    assert_eq!(
        root[1]["blazecore"]["anti_dpi"],
        json!({"udp": "discord_discovery_repeat", "udp_repeats": udp_repeats})
    );
    assert_eq!(
        root[2]["blazecore"]["anti_dpi"],
        json!({
            "tcp": "tls_record_split", "udp": "discord_discovery_repeat",
            "udp_repeats": udp_repeats
        })
    );
}
fn repeat_parameters() -> Value {
    json!({
        "discord": {
            "repeat_copies": 1,
            "repeat_delay_ms": null,
            "repeat_window_ms": null,
            "max_repeat_payload_bytes": null
        }
    })
}
#[test]
fn mask_conditions_have_explicit_controller_and_connection_payloads() {
    let conditions = json!({"all": [
        {"masks": ["example.net", "192.0.2.0/24"]},
        {"destination_port": [443]}
    ]});
    let configs = serde_json::from_value(json!([
        {"clash_api_address": "127.0.0.1:0", "secret": "test"},
        {"name": "entry", "address": "127.0.0.1:0", "protocol": {"type": "socks"},
         "rules": [{"masks": "example.com"}, {"conditions": conditions}]}
    ]))
    .unwrap();
    let mut validated = crate::config::create_server_configs(configs).unwrap();
    let registry = Arc::new(FlowRegistry::default());
    let projected = attach(&mut validated, 1, Some(registry)).unwrap();
    check_payloads(&validated, &projected, conditions);
}
fn check_payloads(validated: &ValidatedConfigs, projected: &[Value], conditions: Value) {
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let payloads = [
        json!({"masks": "example.com"}).to_string(),
        conditions.to_string(),
    ];
    assert_eq!(projected.len(), payloads.len());
    for ((rule, projection), payload) in server.rules.iter().zip(projected).zip(payloads) {
        let labeled_payload = format!("entry (root): {payload}");
        assert_eq!(projection["payload"], labeled_payload);
        let description = rule.criteria.description.as_ref().unwrap();
        assert_eq!(description.payload, payload);
        let flow = register(description);
        assert_eq!(flow.entry.rule_payload, labeled_payload);
    }
}
fn register(description: &RuleDescription) -> super::super::flows::FlowGuard {
    description.context.as_ref().unwrap().register(
        "tcp",
        &crate::address::NetLocation::from_str("example.com:443", None)
            .unwrap()
            .into(),
        Vec::new(),
        &description.payload,
        Default::default(),
    )
}

#[cfg(unix)]
#[test]
fn remote_rule_and_connection_projections_omit_delivery_secrets() {
    let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
    let configs = remote_config(dir.path());
    check_capture(&configs);
    let mut validated = crate::config::create_server_configs(configs).unwrap();
    check_predicates(&validated);
    let registry = Arc::new(FlowRegistry::default());
    let projection = attach(&mut validated, 1, Some(registry.clone())).unwrap();
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let rule = server.rules.iter().next().unwrap();
    let description = rule.criteria.description.as_ref().unwrap();
    let guard = register(description);
    check_diagnostics(&projection, &guard);
}
#[cfg(unix)]
fn remote_source(path: &std::path::Path) -> Value {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(
        path,
        r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = certificate.signing_key.serialize_pem();
    json!({"url": "https://example.invalid/rules?token=QUERY_SENTINEL", "path": path,
    "download": {"bootstrap_url": "system", "client_chain": {
        "address": "127.0.0.1:443", "protocol": {"type": "tls",
            "cert": certificate.cert.pem(), "key": key,
            "protocol": {"type": "socks", "username": "user", "password": "PASSWORD_SENTINEL"}}
    }}})
}
#[cfg(unix)]
fn remote_config(dir: &std::path::Path) -> Vec<crate::config::Config> {
    let source = remote_source(&dir.join("rules.json"));
    serde_json::from_value(json!([
            {"global_settings": {"rule_cache_dir": dir}},
            {"clash_api_address": "127.0.0.1:0", "secret": "controller-secret"},
            {"address": "127.0.0.1:0", "protocol": {"type": "socks"}, "rules": [
                {"masks": {"all": [{"any": [source.clone()]}, {"not": {"not": source}}]}, "action": "allow"}
            ]}
        ])).unwrap()
}
#[cfg(unix)]
fn check_capture(configs: &[crate::config::Config]) {
    let mut captured = configs.to_vec();
    crate::control::catalog::CatalogDraft::capture(&mut captured).unwrap();
    let serialized = serde_json::to_string(&captured).unwrap();
    assert!(serialized.contains("QUERY_SENTINEL"));
    assert!(serialized.contains("PASSWORD_SENTINEL"));
    assert!(serialized.contains("PRIVATE KEY"));
}
#[cfg(unix)]
fn check_predicates(validated: &ValidatedConfigs) {
    for rule in crate::config::resolved_visit::rules(&validated.configs) {
        let retained = serde_json::to_string(&rule.criteria.expression).unwrap();
        for secret in [
            "QUERY_SENTINEL",
            "PASSWORD_SENTINEL",
            "PRIVATE KEY",
            "download",
        ] {
            assert!(
                !retained.contains(secret),
                "delivery metadata retained in predicates: {secret}"
            );
        }
    }
}
#[cfg(unix)]
fn check_diagnostics(projection: &[Value], guard: &super::super::flows::FlowGuard) {
    for diagnostic in [
        serde_json::to_string(projection).unwrap(),
        guard.entry.rule_payload.clone(),
    ] {
        assert!(diagnostic.contains("rules.json"));
        for secret in [
            "QUERY_SENTINEL",
            "PASSWORD_SENTINEL",
            "PRIVATE KEY",
            "CERTIFICATE",
            "download",
        ] {
            assert!(
                !diagnostic.contains(secret),
                "leaked {secret}: {diagnostic}"
            );
        }
    }
}

#[test]
fn sudoku_mask_preserves_nested_rule_scope_and_flow_context() {
    let mut validated = sudoku_config();
    let registry = Arc::new(FlowRegistry::default());
    let rules = attach(&mut validated, 7, Some(registry.clone())).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["blazecore"]["scope"], "root");
    assert_eq!(rules[0]["proxy"], "DIRECT");
    assert_eq!(rules[1]["blazecore"]["inbound"], "masked");
    assert_eq!(
        rules[1]["blazecore"]["scope"],
        "root/sudoku_mask/tls/default"
    );
    assert_eq!(rules[1]["proxy"], "REJECT");
    let context = masked_context(&validated);
    assert!(Arc::ptr_eq(&context.registry, &registry));
    assert_eq!(context.generation, 7);
    assert_eq!(context.inbound, "masked");
    assert_eq!(context.scope, "root/sudoku_mask/tls/default");
    assert_eq!(context.protocol, "Socks5");
}
fn sudoku_config() -> ValidatedConfigs {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let configs = serde_json::from_value(serde_json::json!([{
        "name": "masked",
        "address": "127.0.0.1:1080",
        "rules": "allow-all-direct",
        "protocol": {
            "type": "sudoku_mask",
            "protocol": {
                "type": "tls",
                "default_target": {
                    "cert": cert.cert.pem(),
                    "key": cert.signing_key.serialize_pem(),
                    "override_rules": "block-all",
                    "protocol": {"type": "socks"}
                }
            }
        }
    }]))
    .unwrap();
    crate::config::create_server_configs(configs).unwrap()
}
fn masked_context(validated: &ValidatedConfigs) -> &FlowContext {
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    assert_eq!(inbound_type(&server.protocol), "TLS");
    let ResolvedServerProxyConfig::SudokuMask(mask) = &server.protocol else {
        panic!()
    };
    let ResolvedServerProxyConfig::Tls {
        default_tls_target: Some(target),
        ..
    } = mask.protocol.as_ref()
    else {
        panic!()
    };
    let rule = target.override_rules.iter().next().unwrap();
    flow_context(rule)
}

fn flow_context(rule: &ResolvedRuleConfig) -> &FlowContext {
    rule.criteria
        .description
        .as_ref()
        .unwrap()
        .context
        .as_deref()
        .unwrap()
}

#[test]
fn rule_projection_without_tracking_leaves_flow_context_absent() {
    let configs = serde_json::from_str(
        r#"[{"address":"127.0.0.1:1080","protocol":{"type":"socks"},"rules":"allow-all-direct"}]"#,
    )
    .unwrap();
    let mut validated = crate::config::create_server_configs(configs).unwrap();
    let rules = attach(&mut validated, 1, None).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["proxy"], "DIRECT");
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let rule = server.rules.iter().next().unwrap();
    assert!(
        rule.criteria
            .description
            .as_ref()
            .unwrap()
            .context
            .is_none()
    );
}

#[test]
fn inherited_protocol_rules_are_projected_without_materializing_overrides() {
    let mut validated = websocket_config();
    let rules = attach(&mut validated, 1, Some(Arc::new(FlowRegistry::default()))).unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[1]["blazecore"]["scope"], "root/websocket/0");
    assert_eq!(rules[1]["blazecore"]["inherited"], true);
    assert_eq!(rules[1]["proxy"], "DIRECT");
    assert_eq!(rules[2]["proxy"], "REJECT");
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let ResolvedServerProxyConfig::Websocket { targets } = &server.protocol else {
        panic!()
    };
    assert!(targets.iter().next().unwrap().override_rules.is_empty());
}
fn websocket_config() -> ValidatedConfigs {
    let configs = serde_json::from_str(
        &serde_json::json!([
            {"clash_api_address":"127.0.0.1:9090","secret":"test"},
            {"name":"entry","address":"127.0.0.1:1080","rules":"allow-all-direct",
             "protocol":{"type":"websocket","targets":[
                 {"protocol":{"type":"socks"}},
                 {"protocol":{"type":"socks"},"override_rules":"block-all"}
             ]}}
        ])
        .to_string(),
    )
    .unwrap();
    crate::config::create_server_configs(configs).unwrap()
}
