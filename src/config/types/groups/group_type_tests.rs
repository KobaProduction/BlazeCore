use super::*;
use serde_json::json;

#[test]
fn automatic_policy_errors_name_probe() {
    let automatic = UrlTestConfig {
        strategy: ProbeStrategy::UrlTest,
        expected_status: None,
        fallback: None,
        url: "http://127.0.0.1/".into(),
        interval: 30,
        timeout: 1000,
        tolerance: 50,
        lazy: true,
    };
    let error = automatic.validate().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "automatic probe URL is denied by probe destination policy"
    );
}

#[test]
fn removed_health_check_is_rejected() {
    let base = json!({"client_group":"out", "client_chains":["direct"]});
    for kind in [
        "fallback",
        "least-load",
        "round-robin",
        "selector",
        "url-test",
    ] {
        for check in [
            None,
            Some(json!(null)),
            Some(json!({
                "url":"https://probe.invalid/", "interval_secs":30
            })),
        ] {
            assert_health_setting(base.clone(), kind, check);
        }
    }
}

fn assert_health_setting(mut raw: serde_json::Value, kind: &str, check: Option<serde_json::Value>) {
    raw["type"] = json!(kind);
    if kind != "selector" {
        raw["url"] = json!("https://probe.invalid/");
    }
    let rejected = check.is_some();
    if let Some(check) = check {
        raw["health_check"] = check;
    }
    assert_group_rejected(raw, rejected);
}
fn assert_group_rejected(raw: serde_json::Value, rejected: bool) {
    assert_eq!(
        serde_json::from_value::<ClientConfigGroup>(raw.clone()).is_err(),
        rejected,
        "JSON {raw}"
    );
    assert_eq!(
        serde_json::from_str::<ClientConfigGroup>(&serde_json::to_string(&raw).unwrap()).is_err(),
        rejected,
        "JSON string {raw}"
    );
}

#[test]
fn url_test_defaults_and_serialization_use_only_type() {
    let raw = json!({"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chains":["direct"]});
    let group: ClientConfigGroup = serde_json::from_value(raw).unwrap();
    assert_eq!(
        group.group_type,
        GroupType::UrlTest(UrlTestConfig {
            strategy: ProbeStrategy::UrlTest,
            fallback: None,
            expected_status: None,
            url: "http://probe.invalid/".into(),
            interval: 300,
            timeout: 5000,
            tolerance: 50,
            lazy: true,
        })
    );
    assert_canonical(&group);
}

#[test]
fn probe_strategy_roundtrip_preserves_status_and_reserve() {
    for kind in ["fallback", "round-robin", "least-load", "url-test"] {
        let raw = json!({"client_group":"out", "type":kind, "url":"https://probe.invalid/",
            "fallback":"reserve", "expected_status":"200-204,301",
            "client_chains":[{"chain":["main"]},{"chain":["reserve"]}]});
        let group: ClientConfigGroup = serde_json::from_value(raw).unwrap();
        let encoded = serde_json::to_value(&group).unwrap();
        assert_eq!(encoded["type"], kind);
        assert_eq!(encoded["fallback"], "reserve");
        assert_eq!(encoded["expected_status"], "200-204,301");
        assert!(encoded.get("strategy").is_none());
        assert_eq!(encoded.get("tolerance").is_some(), kind == "url-test");
        let decoded: ClientConfigGroup = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.group_type, group.group_type);
    }
}

#[test]
fn automatic_groups_require_valid_settings() {
    for kind in ["fallback", "least-load", "url-test"] {
        assert_group_rejected(
            json!({"type":kind, "client_group":"a","client_chains":["direct"]}),
            true,
        );
    }
    for kind in ["fallback", "least-load", "round-robin"] {
        let base = json!({"type":kind, "client_group":"a", "client_chains":["direct"],
            "url":"https://probe.invalid/"});
        reject_field(&base, "tolerance", json!(0));
        for expected in ["", " ", "99", "200-600", "301-200"] {
            reject_field(&base, "expected_status", json!(expected));
        }
    }
}

#[test]
fn inline_status_limit_includes_whitespace_in_utf8_bytes() {
    let mut group = json!({"client_group":"out","url":"https://probe.invalid/",
        "client_chains":["direct"]});
    let status = format!("{}200", "\u{3000}".repeat(169));
    assert_eq!(status.len(), 510);
    group["expected_status"] = json!(format!("{status}  "));
    assert_group_rejected(group.clone(), false);
    group["expected_status"] = json!(format!("{status}   "));
    assert_group_rejected(group, true);
}

#[test]
fn fallback_must_be_a_distinct_member_alongside_a_primary() {
    for (backup, valid) in [("direct", true), ("missing", false)] {
        let configs = serde_json::from_value(json!([{
            "client_group":"g", "type":"fallback", "url":"https://probe.invalid/",
            "fallback":backup, "expected_status":"*", "client_chains":[
                {"chain":[{"name":"first", "protocol":{"type":"direct"}}]},
                {"chain":["direct"]}
            ]
        }]))
        .unwrap();
        assert_eq!(crate::config::create_server_configs(configs).is_ok(), valid);
    }
    let configs = serde_json::from_value(json!([{
        "client_group":"g","type":"url-test","fallback":"direct",
        "url":"https://probe.invalid/","client_chains":["direct"]
    }]))
    .unwrap();
    assert!(crate::config::create_server_configs(configs).is_err());
}

fn assert_canonical(group: &ClientConfigGroup) {
    let encoded = serde_json::to_value(group).unwrap();
    assert_eq!(encoded["type"], "url-test");
    assert!(encoded.get("strategy").is_none());
    assert_eq!(
        serde_json::from_value::<ClientConfigGroup>(encoded)
            .unwrap()
            .group_type,
        group.group_type
    );
}

#[test]
fn legacy_group_fields_keep_alternatives_and_serialize_unambiguously() {
    for field in ["client_proxy", "client_proxies"] {
        let group: ClientConfigGroup = serde_json::from_value(json!({
            "client_group": "rr", field: ["a", "b"]
        }))
        .unwrap();
        assert_eq!(group.client_chains.len(), 2);
        let encoded = serde_json::to_value(&group).unwrap();
        assert!(encoded.get(field).is_none());
        let decoded: ClientConfigGroup = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.client_chains.len(), 2);
        for (member, expected) in decoded.client_chains.iter().zip(["a", "b"]) {
            assert_eq!(member.explicit_name(), Some(expected));
        }
    }
    assert_default_group();
}
fn assert_default_group() {
    let group: ClientConfigGroup = serde_json::from_value(json!({
        "client_group": "rr",
        "client_chains": ["direct"]
    }))
    .unwrap();
    assert_eq!(group.group_type, GroupType::RoundRobin);
    assert!(group.default.is_none());
    assert_eq!(
        serde_json::to_value(group).unwrap(),
        json!({
            "client_group": "rr",
            "type": "round-robin",
            "client_chains": {"chain": ["direct"]}
        })
    );
}

#[test]
fn url_test_rejects_removed_unknown_and_incompatible_group_settings() {
    let base = json!({"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chains":["direct"]});
    reject_probe_settings(&base);
    reject_probe_urls(&base);
    reject_non_probe_settings();
    for members in [
        json!([]),
        json!([{"chain":["direct"]}, {"chain":["direct"]}]),
    ] {
        let mut raw = base.clone();
        raw["client_chains"] = members;
        let configs = serde_json::from_value(json!([raw]));
        assert!(
            configs.is_err() || crate::config::create_server_configs(configs.unwrap()).is_err()
        );
    }
}
fn reject_probe_settings(base: &serde_json::Value) {
    for (field, value) in [
        ("strategy", json!("url-test")),
        ("type", json!("urltest")),
        ("type", json!(null)),
        ("type", json!("unsupported")),
        ("default", json!("DIRECT")),
        ("interval", json!(0)),
        ("interval", json!(86401)),
        ("interval", json!(1)),
        ("timeout", json!(0)),
        ("timeout", json!(60001)),
        ("tolerance", json!(-1)),
        ("tolerance", json!(65536)),
        ("lazy", json!("true")),
        ("typo", json!(true)),
    ] {
        reject_field(base, field, value);
    }
}
fn reject_field(base: &serde_json::Value, field: &str, value: serde_json::Value) {
    let mut raw = base.clone();
    raw[field] = value;
    assert!(
        serde_json::from_value::<ClientConfigGroup>(raw.clone()).is_err(),
        "{raw}"
    );
}
fn reject_probe_urls(base: &serde_json::Value) {
    for (field, value) in [
        ("url", json!("ftp://probe.invalid/")),
        ("url", json!("http://u:p@probe.invalid/")),
        ("url", json!("http://127.0.0.1/")),
        ("url", json!("http://[::ffff:127.0.0.1]/")),
        ("url", json!("http://169.254.1.1/")),
        ("url", json!("http://198.18.0.1/")),
        ("url", json!("http://[::]/")),
        ("url", json!("http://224.0.0.1/")),
    ] {
        reject_field(base, field, value);
    }
}
fn reject_non_probe_settings() {
    for kind in ["round-robin", "selector"] {
        for (field, value) in [
            ("url", json!("http://probe.invalid/")),
            ("interval", json!(10)),
            ("timeout", json!(10)),
            ("tolerance", json!(0)),
            ("lazy", json!(false)),
            ("strategy", json!(kind)),
        ] {
            let mut raw = json!({"client_group":"test", "type":kind, "client_chains":["direct"]});
            raw[field] = value;
            assert_group_rejected(raw, kind != "round-robin" || field != "url");
        }
    }
}
