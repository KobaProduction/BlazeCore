use super::*;
use blazecore_domain::anti_dpi::{StrategyKind, TcpProfileDecision, TcpProtocol, TcpRejectReason};
#[test]
fn profiled_direct_binds_only_the_selected_rule_after_expansion() {
    let mut configs = config();
    let inherited = configs[2]["rules"][0].clone();
    configs[2]["rules"] = json!(["shared", {"conditions": {"any_destination": true}}]);
    configs.push(json!({"rule_group": "shared", "rules": [inherited]}));
    let result = validate(configs).unwrap();
    let server = server(&result);
    let mut rules = server.rules.iter();
    let inherited = rules.next().unwrap();
    let profile = inherited.criteria.anti_dpi.as_ref().unwrap();
    assert_eq!(serde_json::to_value(profile).unwrap(), json!("split"));
    assert!(profile.strategies().is_ok());
    assert!(rules.next().unwrap().criteria.anti_dpi.is_none());
}

#[test]
fn profiled_direct_binds_distinct_transport_profiles() {
    for (strategy, expected) in [
        (
            "quic_initial_repeat",
            DatagramStrategy::QuicInitialRepeat(QuicRepeatBudget::default()),
        ),
        (
            "discord_discovery_repeat",
            DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
        ),
    ] {
        let mut configs = transport_config();
        configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["strategy"] = json!(strategy);
        assert_profile_roundtrip(&configs);
        let result = validate(configs).unwrap();
        assert_transport(first_profile(&result), expected);
    }
}

fn assert_transport(profile: &AntiDpiProfileRef, expected: DatagramStrategy) {
    let strategies = profile.strategies().unwrap();
    assert!(matches!(
        strategies.fixed(),
        Some(Strategy::Stream(StreamStrategy::TcpWriteSplit(_)))
    ));
    assert_eq!(strategies.udp(), Some(UdpProfiles::Fixed(expected)));
    assert_eq!(
        serde_json::to_value(profile).unwrap(),
        json!({"tcp": "split", "udp": "repeat"})
    );
}

#[test]
fn profiled_direct_binds_and_validates_both_tcp_protocol_profiles() {
    let mut configs = transport_config();
    configs[0]["global_settings"]["anti_dpi_profiles"]["tls"] =
        json!({"strategy": "tls_record_split"});
    configs[1]["anti_dpi"] = json!({"tcp": {"tls": "tls", "http": "split"}});
    let validated = validate(configs.clone()).unwrap();
    let profile = first_profile(&validated);
    assert_eq!(
        serde_json::to_value(profile).unwrap(),
        configs[1]["anti_dpi"]
    );
    assert_protocols(profile);
    let mut wrong_lane = configs.clone();
    wrong_lane[1]["anti_dpi"]["tcp"]["http"] = json!("repeat");
    rejects(wrong_lane, "require TCP profiles");
    let mut with_udp = configs.clone();
    with_udp[1]["anti_dpi"]["udp"] = json!("repeat");
    assert!(validate(with_udp).is_ok());
    configs[1]["client_chain"]["tcp_settings"] = json!({"no_delay": false});
    rejects(configs, "tcp_write_split requires TCP_NODELAY");
}

fn assert_protocols(profile: &AntiDpiProfileRef) {
    let strategies = profile.strategies().unwrap();
    assert!(strategies.udp().is_none());
    assert!(matches!(strategies.for_tcp(None), TcpProfileDecision::Pass));
    for (protocol, kind) in [
        (TcpProtocol::Tls, StrategyKind::TlsRecordSplit),
        (TcpProtocol::Http, StrategyKind::TcpWriteSplit),
    ] {
        let TcpProfileDecision::Apply(strategy) = strategies.for_tcp(Some(protocol)) else {
            panic!("expected a protocol profile");
        };
        assert_eq!(strategy.kind(), kind);
    }
}

#[test]
fn profiled_direct_validates_unmatched_tcp_policy() {
    let mut configs = transport_config();
    for (lane, present, missing) in [
        ("tls", TcpProtocol::Tls, TcpProtocol::Http),
        ("http", TcpProtocol::Http, TcpProtocol::Tls),
    ] {
        configs[1]["anti_dpi"] = json!({"tcp": {"unmatched": "reject"}});
        configs[1]["anti_dpi"]["tcp"][lane] = json!("split");
        let validated = validate(configs.clone()).unwrap();
        let profile = first_profile(&validated);
        assert_eq!(
            serde_json::to_value(profile).unwrap(),
            configs[1]["anti_dpi"]
        );
        assert_unmatched(profile, present, missing);
    }

    reject_unmatched_policy(configs);
}

fn assert_unmatched(profile: &AntiDpiProfileRef, present: TcpProtocol, missing: TcpProtocol) {
    let strategies = profile.strategies().unwrap();
    assert!(matches!(
        strategies.for_tcp(Some(present)),
        TcpProfileDecision::Apply(_)
    ));
    assert!(matches!(
        strategies.for_tcp(Some(missing)),
        TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
    ));
    assert!(matches!(
        strategies.for_tcp(None),
        TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
    ));
}

fn voice_config() -> Vec<Value> {
    let mut base = transport_config();
    base[0]["global_settings"]["anti_dpi_profiles"]["voice"] =
        json!({"strategy": "discord_discovery_repeat"});
    base
}

type LaneCase = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn lanes(tcp: &'static str, udp: &'static str) -> [LaneCase; 7] {
    [
        ("tcp", "tls", "http", "split", tcp),
        ("tcp", "http", "tls", "split", tcp),
        ("udp", "quic", "discord", "repeat", udp),
        ("udp", "discord", "quic", "voice", udp),
        ("udp", "quic", "stun", "repeat", udp),
        ("udp", "quic", "wireguard", "repeat", udp),
        ("udp", "quic", "dtls", "repeat", udp),
    ]
}

#[test]
fn profiled_direct_requires_a_named_profile_alongside_explicit_pass_lanes() {
    let tcp_required = "anti_dpi.tcp requires at least one of tls or http to name a profile";
    let udp_required = "anti_dpi.udp requires at least one of quic, discord, stun, wireguard, or dtls to name a profile";
    for (transport, named_lane, pass_lane, profile, missing_profile) in
        lanes(tcp_required, udp_required)
    {
        let mut configs = voice_config();
        let binding = json!({(transport): {
            (named_lane): profile, (pass_lane): {"action": "pass"}, "unmatched": "reject",
        }});
        configs[1]["anti_dpi"] = binding.clone();
        configs[2]["rules"][0]["conditions"] = json!({"protocol": pass_lane});
        validate(configs.clone()).unwrap();
        reject_bad_actions(configs.clone(), transport, pass_lane);
        configs[1]["anti_dpi"][transport][named_lane] = json!({"action": "pass"});
        rejects(configs, missing_profile);
    }
}

fn reject_bad_actions(mut configs: Vec<Value>, transport: &str, pass_lane: &str) {
    for invalid_lane in [
        json!({"action": "drop"}),
        json!({"action": "pass", "extra": true}),
    ] {
        configs[1]["anti_dpi"][transport][pass_lane] = invalid_lane;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}
#[test]
fn profiled_direct_rejects_rules_restricted_to_explicitly_rejected_lanes() {
    let tcp = "anti_dpi strict TCP protocol map rejects every possible match for this rule";
    let udp = "anti_dpi strict UDP protocol map rejects every possible match for this rule";
    for (transport, named_lane, rejected_lane, profile, diagnostic) in lanes(tcp, udp) {
        let mut configs = voice_config();
        configs[1]["anti_dpi"] = json!({(transport): {
            (named_lane): profile, (rejected_lane): {"action": "reject"}, "unmatched": "pass",
        }});
        configs[2]["rules"][0]["conditions"] = json!({"protocol": rejected_lane});
        rejects(configs.clone(), diagnostic);

        check_mixed_lanes(configs.clone(), transport, named_lane, rejected_lane);

        configs[2]["rules"][0]["conditions"] = json!({"any_destination": true});
        validate(configs.clone()).unwrap();
        configs[1]["anti_dpi"][transport][named_lane] = json!({"action": "pass"});
        rejects(configs, "to name a profile");
    }
}

fn assert_explicit_rejection(profile: &AntiDpiProfileRef, rejected_lane: &str) {
    let strategies = profile.strategies().unwrap();
    let rejected = if rejected_lane == "tls" {
        TcpProtocol::Tls
    } else {
        TcpProtocol::Http
    };
    assert!(matches!(
        strategies.for_tcp(Some(rejected)),
        TcpProfileDecision::Reject(TcpRejectReason::Explicit(protocol)) if protocol == rejected
    ));
    assert!(matches!(strategies.for_tcp(None), TcpProfileDecision::Pass));
}

#[test]
fn profiled_direct_rejects_proven_disjoint_strict_tcp_rules() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!({"tcp": {"http": "split", "unmatched": "reject"}});
    assert_disjoint_tcp(configs.clone());
    assert_allowed_tcp(configs.clone());
    let tls_or_quic = json!({"any": [{"protocol": "tls"}, {"protocol": "quic"}]});
    configs[2]["rules"][0]["conditions"] = tls_or_quic;
    configs[1]["anti_dpi"]["udp"] = json!("repeat");
    validate(configs.clone()).unwrap();

    configs[2]["rules"][0]["conditions"] = json!({"protocol": "tls"});
    configs[1]["anti_dpi"] = json!({"tcp": {"http": "split"}});
    validate(configs).unwrap();
}

fn assert_disjoint_tcp(mut configs: Vec<Value>) {
    let tls_or_quic = json!({"any": [{"protocol": "tls"}, {"protocol": "quic"}]});
    let disjoint = "anti_dpi strict TCP protocol map rejects every possible match for this rule";
    for conditions in [
        json!({"protocol": "tls"}),
        json!({"all": [{"network": "tcp"}, {"not": {"protocol": "http"}}]}),
        json!({"all": [{"protocol": "tls"}, {"masks": "example.test:443"}]}),
        tls_or_quic,
    ] {
        configs[2]["rules"][0]["conditions"] = conditions;
        rejects(configs.clone(), disjoint);
    }
}
fn assert_allowed_tcp(mut configs: Vec<Value>) {
    for conditions in [
        json!({"protocol": "http"}),
        json!({"not": {"protocol": "tls"}}),
        json!({"any": [{"protocol": "tls"}, {"destination_port": [443]}]}),
        json!({"masks": "example.test:443"}),
        json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
    ] {
        configs[2]["rules"][0]["conditions"] = conditions;
        validate(configs.clone()).unwrap();
    }
}

#[test]
fn profiled_direct_rejects_proven_disjoint_strict_udp_rules() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!({"udp": {"quic": "repeat", "unmatched": "reject"}});
    let disjoint = "anti_dpi strict UDP protocol map rejects every possible match for this rule";
    assert_disjoint_udp(configs.clone(), disjoint);
    assert_allowed_udp(configs.clone());
    configs[2]["rules"][0]["conditions"] =
        json!({"any": [{"protocol": "tls"}, {"protocol": "discord"}]});
    configs[1]["anti_dpi"]["tcp"] = json!({"tls": "split", "unmatched": "reject"});
    validate(configs.clone()).unwrap();
    configs[1]["anti_dpi"]["tcp"] = json!({"http": "split", "unmatched": "reject"});
    rejects(configs.clone(), disjoint);

    configs[2]["rules"][0]["conditions"] = json!({"protocol": "discord"});
    for binding in [json!("repeat"), json!({"udp": {"quic": "repeat"}})] {
        configs[1]["anti_dpi"] = binding;
        validate(configs.clone()).unwrap();
    }
}
fn assert_disjoint_udp(mut configs: Vec<Value>, disjoint: &str) {
    for conditions in [
        json!({"protocol": "discord"}),
        json!({"protocol": ["stun", "dtls", "wireguard"]}),
        json!({"all": [
            {"any": [{"protocol": "quic"}, {"protocol": "discord"}]},
            {"not": {"protocol": "quic"}},
        ]}),
    ] {
        configs[2]["rules"][0]["conditions"] = conditions;
        rejects(configs.clone(), disjoint);
    }
}
fn assert_allowed_udp(mut configs: Vec<Value>) {
    for conditions in [
        json!({"protocol": "quic"}),
        json!({"any": [{"protocol": "discord"}, {"destination_port": [443]}]}),
        json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
        json!({"all": [
            {"network": "udp"},
            {"not": {"protocol": ["quic", "discord", "stun", "dtls", "wireguard"]}},
        ]}),
    ] {
        configs[2]["rules"][0]["conditions"] = conditions;
        validate(configs.clone()).unwrap();
    }
}
fn assert_profile_roundtrip(configs: &[Value]) {
    let source: crate::config::Config = serde_json::from_value(configs[1].clone()).unwrap();
    assert_eq!(
        serde_json::to_value(source).unwrap()["anti_dpi"],
        configs[1]["anti_dpi"]
    );
}

fn reject_unmatched_policy(mut configs: Vec<Value>) {
    configs[1]["anti_dpi"] = json!({"tcp": {"unmatched": "reject"}});
    rejects(
        configs.clone(),
        "anti_dpi.tcp requires at least one of tls or http",
    );
    configs[1]["anti_dpi"] = json!({"tcp": {"http": "split", "unmatched": "drop"}});
    rejects(configs, "invalid profiled Direct outbound");
}

fn check_mixed_lanes(
    mut configs: Vec<Value>,
    transport: &str,
    named_lane: &str,
    rejected_lane: &str,
) {
    configs[2]["rules"][0]["conditions"] = json!({"protocol": [rejected_lane, named_lane]});
    let validated = validate(configs).unwrap();
    if transport == "tcp" {
        assert_explicit_rejection(first_profile(&validated), rejected_lane);
    }
}
