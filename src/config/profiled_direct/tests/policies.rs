use super::*;
#[test]
fn profiled_direct_validates_udp_protocol_bindings() {
    let mut configs = udp_config();
    assert_udp_profiles(&configs);
    check_tcp_compatibility(&configs);
    check_datagram_protocols(&configs);
    for (binding, why) in invalid_udp_bindings() {
        configs[1]["anti_dpi"] = binding;
        rejects(configs.clone(), why);
    }
}

fn udp_config() -> Vec<Value> {
    let mut configs = transport_config();
    configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["max_initial_datagrams"] =
        json!(2);
    configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["repeat_window_ms"] = json!(50);
    configs[0]["global_settings"]["anti_dpi_profiles"]["discovery"] =
        json!({"strategy": "discord_discovery_repeat", "repeat_copies": 2});
    configs[0]["global_settings"]["anti_dpi_profiles"]["binding"] =
        json!({"strategy": "stun_binding_repeat", "repeat_copies": 2});
    configs[1]["anti_dpi"] =
        json!({"udp": {"quic": "repeat", "discord": "discovery", "stun": "binding"}});
    configs
}
fn assert_udp_profiles(configs: &[Value]) {
    let validated = validate(configs.to_vec()).unwrap();
    let profile = first_profile(&validated);
    let strategies = profile.strategies().unwrap();
    assert!(!strategies.supports_tcp());
    let Some(UdpProfiles::ByProtocol(protocols)) = strategies.udp() else {
        panic!("expected UDP protocol binding")
    };
    assert_repeats(protocols);
    assert_eq!(
        serde_json::to_value(profile).unwrap(),
        configs[1]["anti_dpi"]
    );
}
fn assert_repeats(protocols: blazecore_domain::anti_dpi::UdpProtocolProfiles) {
    assert_eq!(
        protocols.quic(),
        Some(DatagramStrategy::QuicInitialRepeat(
            QuicRepeatBudget::new(2, 50).unwrap()
        ))
    );
    assert_eq!(
        protocols.discord(),
        Some(DatagramStrategy::DiscordDiscoveryRepeat(
            RepeatCopies::Two.into()
        ))
    );
    assert_eq!(
        protocols.stun(),
        Some(DatagramStrategy::StunBindingRepeat(
            RepeatCopies::Two.into()
        ))
    );
}
fn check_tcp_compatibility(configs: &[Value]) {
    for tcp in [
        json!("split"),
        json!({"tls": "split", "unmatched": "reject"}),
    ] {
        let mut paired = configs.to_vec();
        paired[1]["anti_dpi"]["tcp"] = tcp;
        assert!(validate(paired).is_ok());
    }
    let mut tcp_only_rule = configs.to_vec();
    tcp_only_rule[2]["rules"][0]["conditions"] = json!({"network": "tcp"});
    rejects(
        tcp_only_rule,
        "UDP profile is incompatible with a TCP-only rule",
    );
}
fn check_datagram_protocols(configs: &[Value]) {
    for (protocol, name, strategy) in [
        ("stun", "binding", None),
        (
            "wireguard",
            "wireguard",
            Some(json!({"strategy":"wireguard_initiation_repeat","repeat_copies":2})),
        ),
        (
            "dtls",
            "dtls",
            Some(json!({"strategy":"dtls_client_hello_repeat","repeat_copies":2})),
        ),
        (
            "quic",
            "reorder",
            Some(json!({"strategy":"quic_initial_reorder","hold_ms":100})),
        ),
    ] {
        validate_datagram(configs.to_vec(), protocol, name, strategy);
    }
}

const INVALID_UDP: [(&str, &str, &str); 5] = [
    (
        "quic",
        "discovery",
        "anti_dpi.udp.quic requires quic_initial_repeat",
    ),
    (
        "discord",
        "repeat",
        "anti_dpi.udp.discord requires discord_discovery_repeat",
    ),
    (
        "stun",
        "discovery",
        "anti_dpi.udp.stun requires stun_binding_repeat",
    ),
    (
        "wireguard",
        "discovery",
        "anti_dpi.udp.wireguard requires wireguard_initiation_repeat",
    ),
    (
        "dtls",
        "discovery",
        "anti_dpi.udp.dtls requires dtls_client_hello_repeat",
    ),
];
fn invalid_udp_bindings() -> Vec<(Value, &'static str)> {
    let mut cases = vec![
        (
            json!({"udp": {}}),
            "requires at least one of quic, discord, stun, wireguard, or dtls",
        ),
        (
            json!({"tcp": "repeat", "udp": {"quic": "repeat"}}),
            "anti_dpi.tcp requires a TCP profile",
        ),
    ];
    for (name, value, why) in INVALID_UDP {
        cases.push((json!({"udp":{(name):value}}), why));
    }
    cases
}

#[test]
fn profiled_direct_rejects_bad_transport_profile_maps() {
    for (binding, expected) in invalid_maps() {
        let mut configs = transport_config();
        configs.pop();
        configs[1]["anti_dpi"] = binding;
        rejects(configs, expected);
    }
    let mut configs = transport_config();
    configs[1]["client_chain"]["tcp_settings"] = json!({"no_delay": false});
    rejects(configs, "requires TCP_NODELAY");

    let mut configs = transport_config();
    configs[2]["rules"][0]["anti_dpi"] = configs[1]["anti_dpi"].clone();
    rejects(
        configs.clone(),
        r#"profiled Direct outbound "protected" cannot be combined with rule-level anti_dpi"#,
    );

    configs[2]["rules"][0]["client_chain"] = json!("direct");
    validate(configs).unwrap();
}

fn invalid_maps() -> [(Value, &'static str); 7] {
    let bad = "invalid profiled Direct outbound";
    let unknown = "unknown anti_dpi profile";
    [
        (json!({"tcp":"split"}), bad),
        (json!({"udp":"repeat"}), bad),
        (json!({"tcp":"split","udp":"repeat","other":"split"}), bad),
        (
            json!({"tcp":"repeat","udp":"repeat"}),
            "anti_dpi.tcp requires a TCP profile",
        ),
        (
            json!({"tcp":"split","udp":"split"}),
            "anti_dpi.udp requires a UDP profile",
        ),
        (json!({"tcp":"","udp":"repeat"}), unknown),
        (json!({"tcp":"split","udp":"missing"}), unknown),
    ]
}

#[test]
fn profiled_direct_rejects_bad_declarations_even_when_unused() {
    let mut base = config();
    base.pop();
    for (field, value, expected) in invalid_declarations() {
        let mut configs = base.clone();
        configs[1][field] = value;
        rejects(configs, expected);
    }

    base.push(json!({"client_group": "protected", "client_chain": "direct"}));
    rejects(base, "client group already exists");
}

type BadField = (&'static str, Value, &'static str);
fn invalid_declarations() -> [BadField; 6] {
    let chain = "client_chain";
    let direct = "client_chain must be direct";
    let socks = json!({"address":"127.0.0.1:1081","protocol":{"type":"socks"}});
    let delayed = json!({"protocol":{"type":"direct"},"tcp_settings":{"no_delay":false}});
    [
        ("anti_dpi", json!(""), "unknown anti_dpi profile"),
        ("anti_dpi", json!("missing"), "unknown anti_dpi profile"),
        (
            "client_group",
            json!("direct"),
            "client group already exists",
        ),
        (chain, json!("generic"), direct),
        (chain, socks, direct),
        (chain, delayed, "requires TCP_NODELAY"),
    ]
}
#[test]
fn profiled_direct_rejects_conflicting_or_composed_rule_routes() {
    let mut configs = config();
    configs[2]["rules"][0]["anti_dpi"] = json!("split");
    rejects(configs, "cannot be combined with rule-level anti_dpi");

    for route in [
        json!({"chain": ["protected", "direct"]}),
        json!({"chain": [{"pool": ["protected", "direct"]}]}),
        json!([{"chain": ["protected"]}, {"chain": ["direct"]}]),
    ] {
        let mut configs = config();
        configs[2]["rules"][0]["client_chain"] = route;
        rejects(
            configs,
            "must be the sole hop in the sole route alternative",
        );
    }
}

#[test]
fn profiled_direct_is_excluded_from_generic_groups_and_claims_control_names() {
    let mut configs = config();
    configs.push(json!({"client_group": "generic", "client_chain": "protected"}));
    rejects(configs, "references unknown group 'protected'");

    let mut configs = config();
    configs.push(json!({
        "dns_group": "resolver",
        "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": "protected"}]
    }));
    rejects(configs, "Unknown client group: protected");

    assert_control_names();
}
fn assert_control_names() {
    let mut configs = config();
    configs.push(json!({"clash_api_address": "127.0.0.1:9090", "secret": "test"}));
    let result = validate(configs).unwrap();
    let catalog = result.catalog.unwrap();
    assert!(!catalog.nodes.contains_key("protected"));

    for name in ["DIRECT", "REJECT", "GLOBAL", "ingress"] {
        let mut configs = config();
        configs[1]["client_group"] = json!(name);
        configs[2]["name"] = json!("ingress");
        configs.push(json!({"clash_api_address": "127.0.0.1:9090", "secret": "test"}));
        rejects(configs, "invalid or duplicate control name");
    }
}

fn validate_datagram(mut rule: Vec<Value>, protocol: &str, name: &str, strategy: Option<Value>) {
    if let Some(strategy) = strategy {
        rule[0]["global_settings"]["anti_dpi_profiles"][name] = strategy;
    }
    rule[1]["anti_dpi"] = json!({"udp":{(protocol):name,"unmatched":"reject"}});
    rule[2]["rules"][0]["conditions"] = json!({"protocol":protocol});
    validate(rule).unwrap();
}
