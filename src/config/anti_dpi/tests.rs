use super::stream::parse_hostname_marker;
use super::*;
use blazecore_domain::anti_dpi::StrategyKind;
use serde_json::{Value, json};
mod budgets;
mod host;
mod records;
mod writes;
#[test]
fn required_udp_rule_resolves_transport_pair_and_quic_map() {
    let profiles = serde_json::from_value(json!({
        "tls":{"strategy":"tls_record_split"},
        "h3":{"strategy":"quic_initial_repeat"}
    }))
    .unwrap();
    for binding in [
        json!({"tcp":"tls","udp":"h3"}),
        json!({"tcp":"tls","udp":{"quic":"h3"}}),
    ] {
        let mut profile =
            AntiDpiProfileRef::for_rule(serde_json::from_value(binding).unwrap(), true);
        profile.bind(&profiles).unwrap();
        let strategies = profile.strategies().unwrap();
        assert!(
            strategies.is_required() && strategies.supports_tcp() && strategies.udp().is_some()
        );
    }
}

fn example_settings(kind: StrategyKind) -> Value {
    match kind {
        StrategyKind::HttpHostCase => json!({"host_spelling": "HOST"}),
        StrategyKind::TcpClientHelloChunk => json!({"chunk_bytes": 64}),
        StrategyKind::TcpHostnameSplit => json!({"points": ["middle"]}),
        StrategyKind::TcpPipeline => json!({
            "prepare": {"strategy": "tls_record_split"},
            "tcp_write_split": {"first_write_bytes": 4},
        }),
        StrategyKind::TcpWriteSplit => json!({"first_write_bytes": 4}),
        StrategyKind::TlsClientHelloRecordVersion => json!({"record_version": "tls10"}),
        _ => json!({}),
    }
}
#[test]
fn advertised_outbound_strategies_match_config_tags_and_transports() {
    for &kind in StrategyKind::TCP.iter().chain(StrategyKind::UDP) {
        let mut input = example_settings(kind);
        input["strategy"] = json!(kind.as_str());
        let config: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
        let strategy = config.to_strategy().unwrap();
        assert_eq!(strategy.kind(), kind);
        assert_eq!(strategy.is_udp(), StrategyKind::UDP.contains(&kind));
        assert_eq!(
            serde_json::to_value(config).unwrap()["strategy"],
            kind.as_str()
        );
    }
}

#[test]
fn tls_client_hello_coalesce_rejects_unknown_fields_at_both_config_sites() {
    let config = json!({
        "strategy": "tls_client_hello_coalesce",
        "record_version": "tls12",
    });
    assert!(serde_json::from_value::<AntiDpiProfileConfig>(config.clone()).is_err());
    assert!(serde_json::from_value::<TcpPreparationConfig>(config).is_err());
}

fn transport_profile_configs(rule: Value) -> Vec<Value> {
    vec![
        json!({"global_settings": {"anti_dpi_profiles": {
            "tcp": {"strategy": "tls_record_split"},
            "udp": {"strategy": "quic_initial_repeat"}
        }}}),
        json!({
            "address": "127.0.0.1:1080",
            "protocol": {"type": "socks"},
            "rules": [rule],
        }),
    ]
}

const TCP_CONFLICT: &str = "anti_dpi TCP profile is incompatible with a UDP-only rule";
const UDP_CONFLICT: &str = "anti_dpi UDP profile is incompatible with a TCP-only rule";
fn conflicts() -> [(&'static str, Value, &'static str); 4] {
    [
        ("tcp", json!({"network": "udp"}), TCP_CONFLICT),
        ("udp", json!({"network": "tcp"}), UDP_CONFLICT),
        (
            "udp",
            json!({"all": [{"not": {"network": "udp"}}, {"domain": ["test.example"]}]}),
            UDP_CONFLICT,
        ),
        (
            "tcp",
            json!({"any": [{"protocol": "quic"}, {"protocol": "discord"}]}),
            TCP_CONFLICT,
        ),
    ]
}
#[test]
fn anti_dpi_rejects_proven_transport_contradictions() {
    for (profile, conditions, expected) in conflicts() {
        let configs =
            transport_profile_configs(json!({"conditions": conditions, "anti_dpi": profile}));
        let error = crate::config::create_server_configs(
            serde_json::from_value(Value::Array(configs)).unwrap(),
        )
        .err()
        .expect("transport mismatch rejected during validation");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), expected);
    }
    check_named_conflict();
}
fn check_named_conflict() {
    let mut configs = transport_profile_configs(
        json!({"conditions": {"protocol": "quic"}, "client_chain": "named"}),
    );
    configs.push(json!({"client_group": "named", "client_chain": "direct", "anti_dpi": "tcp"}));
    let error = crate::config::create_server_configs(
        serde_json::from_value(Value::Array(configs)).unwrap(),
    )
    .err()
    .expect("named transport mismatch rejected during validation");
    assert_eq!(error.to_string(), TCP_CONFLICT);
}

fn supported_rules() -> [(&'static str, Value); 6] {
    [
        (
            "tcp",
            json!({"all": [{"network": "tcp"}, {"protocol": "tls"}]}),
        ),
        (
            "udp",
            json!({"all": [{"network": "udp"}, {"protocol": "quic"}]}),
        ),
        ("tcp", json!({"not": {"protocol": "tls"}})),
        (
            "tcp",
            json!({"any": [{"network": "udp"}, {"domain": ["test.example"]}]}),
        ),
        ("udp", json!({"destination_port": [443]})),
        (
            "tcp",
            json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
        ),
    ]
}
#[test]
fn anti_dpi_accepts_ambiguous_or_supported_rule_transports() {
    for (profile, conditions) in supported_rules() {
        let configs =
            transport_profile_configs(json!({"conditions": conditions, "anti_dpi": profile}));
        crate::config::create_server_configs(
            serde_json::from_value(Value::Array(configs)).unwrap(),
        )
        .unwrap();
    }

    let mut configs = transport_profile_configs(
        json!({"conditions": {"network": "udp"}, "client_chain": "named"}),
    );
    configs.push(json!({"client_group": "named", "client_chain": "direct", "anti_dpi": {"tcp": "tcp", "udp": "udp"}}));
    crate::config::create_server_configs(serde_json::from_value(Value::Array(configs)).unwrap())
        .unwrap();
}
