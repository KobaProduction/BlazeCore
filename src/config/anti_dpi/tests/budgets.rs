use super::*;
const REPEAT_STRATEGIES: [&str; 6] = [
    "quic_initial_repeat",
    "udp_initial_repeat",
    "discord_discovery_repeat",
    "dtls_client_hello_repeat",
    "stun_binding_repeat",
    "wireguard_initiation_repeat",
];
fn round_trip(value: Value) -> AntiDpiProfileConfig {
    let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&config).unwrap(), value);
    config
}
fn datagram(input: Value) -> DatagramStrategy {
    round_trip(input).to_strategy().unwrap().datagram().unwrap()
}
fn reject_budget(input: Value) {
    let config: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
    assert!(config.to_strategy().is_err());
}
#[test]
fn udp_repeat_hop_limit_is_typed_and_requires_linux_or_windows() {
    for strategy in REPEAT_STRATEGIES {
        assert_eq!(
            datagram(json!({"strategy":strategy})).repeat_hop_limit(),
            None
        );
        for hop_limit in [NonZeroU8::MIN, NonZeroU8::MAX] {
            assert_hop_limit(strategy, hop_limit);
        }
    }
}
fn assert_hop_limit(strategy: &str, hop_limit: NonZeroU8) {
    let input = json!({"strategy": strategy, "repeat_hop_limit": hop_limit});
    let config = round_trip(input);
    let result = config.to_strategy();
    if UDP_REPEAT_HOP_LIMIT_AVAILABLE {
        assert_eq!(
            result.unwrap().datagram().unwrap().repeat_hop_limit(),
            Some(hop_limit),
        );
    } else {
        assert_eq!(
            result.unwrap_err().to_string(),
            "repeat_hop_limit requires a Linux or Windows build",
        );
    }
}
#[test]
fn udp_repeat_hop_limit_rejects_invalid_values_and_reorder() {
    for value in [Value::Null, json!(0), json!(-1), json!(256), json!("37")] {
        let config = json!({"strategy": "stun_binding_repeat", "repeat_hop_limit": value});
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(config).is_err());
    }
    let config = json!({"strategy": "quic_initial_reorder", "repeat_hop_limit": 37});
    assert!(serde_json::from_value::<AntiDpiProfileConfig>(config).is_err());
}

#[test]
fn quic_initial_reorder_hold_is_optional_and_bounded() {
    for (input, expected) in [(None, 20), (Some(1), 1), (Some(100), 100)] {
        let mut profile = json!({"strategy": "quic_initial_reorder"});
        if let Some(ms) = input {
            profile["hold_ms"] = json!(ms);
        }
        let strategy = datagram(profile);
        assert!(
            matches!(strategy, DatagramStrategy::QuicInitialReorder(budget)
                if budget.hold_ms() == expected)
        );
        assert_eq!(strategy.quic_repeat_budget(), None);
    }
    for ms in [0, 101] {
        reject_budget(json!({"strategy":"quic_initial_reorder","hold_ms":ms}));
    }
    for (field, invalid) in [("hold_ms", Value::Null), ("repeat_copies", json!(1))] {
        let mut profile = json!({"strategy": "quic_initial_reorder"});
        profile[field] = invalid;
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(profile).is_err());
    }
}

#[test]
fn quic_initial_reorder_datagram_limit_is_optional_and_bounded() {
    for (input, expected) in [(None, 2), (Some(2), 2), (Some(3), 3), (Some(4), 4)] {
        let mut profile = json!({"strategy": "quic_initial_reorder"});
        if let Some(limit) = input {
            profile["max_initial_datagrams"] = json!(limit);
        }
        let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), profile);
        assert!(matches!(
            config.to_strategy().unwrap().datagram(),
            Some(DatagramStrategy::QuicInitialReorder(budget))
                if budget.max_initial_datagrams() == expected
        ));
    }
    for limit in [1, 5] {
        let config: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "quic_initial_reorder", "max_initial_datagrams": limit,
        }))
        .unwrap();
        assert!(config.to_strategy().is_err());
    }
}
#[test]
fn quic_initial_reorder_requires_an_exact_permutation_and_bounded_spacing() {
    let profile = json!({
        "strategy": "quic_initial_reorder",
        "max_initial_datagrams": 4,
        "initial_order": [3, 1, 4, 2],
        "inter_send_delay_ms": 50,
    });
    let DatagramStrategy::QuicInitialReorder(budget) = datagram(profile.clone()) else {
        panic!("expected QUIC reorder")
    };
    assert_eq!(budget.initial_order(), Some(&[3, 1, 4, 2][..]));
    assert_eq!(budget.inter_send_delay_ms(), Some(50));
    assert!(budget.with_max_initial_datagrams(3).is_none());
    reject_invalid_order(&profile);
}
fn reject_invalid_order(profile: &Value) {
    for (field, invalid) in [
        ("initial_order", json!([1, 2, 3])),
        ("initial_order", json!([1, 2, 2, 4])),
        ("initial_order", json!([0, 1, 2, 3])),
        ("initial_order", json!([1, 2, 3, 5])),
        ("inter_send_delay_ms", json!(0)),
        ("inter_send_delay_ms", json!(51)),
    ] {
        let mut profile = profile.clone();
        profile[field] = invalid;
        let config: AntiDpiProfileConfig = serde_json::from_value(profile).unwrap();
        assert!(config.to_strategy().is_err(), "{field}");
    }
    for field in ["initial_order", "inter_send_delay_ms"] {
        let mut profile = profile.clone();
        profile[field] = Value::Null;
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(profile).is_err());
    }
}

#[test]
fn dtls_client_hello_repeat_datagram_limit_is_optional_and_bounded() {
    for (limit, expected, window) in [(None, 1, None), (Some(1), 1, None), (Some(4), 4, Some(300))]
    {
        let mut profile = json!({"strategy": "dtls_client_hello_repeat"});
        if let Some(limit) = limit {
            profile["max_initial_datagrams"] = json!(limit);
        }
        let DatagramStrategy::DtlsClientHelloRepeat(budget) = datagram(profile) else {
            panic!("expected a DTLS profile")
        };
        assert_eq!(budget.max_initial_datagrams(), expected);
        assert_eq!(budget.effective_window_ms(), window);
    }
    for limit in [0, 5] {
        reject_budget(json!({"strategy":"dtls_client_hello_repeat","max_initial_datagrams":limit}));
    }
}

#[test]
fn dtls_repeat_after_cookie_uses_the_same_configured_window() {
    for (window, expected) in [(None, 300), (Some(75), 75)] {
        let mut profile =
            json!({"strategy": "dtls_client_hello_repeat", "repeat_after_cookie": true});
        if let Some(window) = window {
            profile["repeat_window_ms"] = json!(window);
        }
        let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), profile);
        let Some(DatagramStrategy::DtlsClientHelloRepeat(budget)) =
            config.to_strategy().unwrap().datagram()
        else {
            panic!("expected a DTLS profile");
        };
        assert!(budget.repeat_after_cookie());
        assert!(budget.tracks_flight());
        assert_eq!(budget.max_initial_datagrams(), 1);
        assert_eq!(budget.effective_window_ms(), Some(expected));
    }
}

#[test]
fn one_shot_repeat_window_and_payload_budget_are_optional_and_bounded() {
    for strategy in [
        "discord_discovery_repeat",
        "dtls_client_hello_repeat",
        "stun_binding_repeat",
        "wireguard_initiation_repeat",
    ] {
        for value in [
            json!({"strategy": strategy}),
            json!({"strategy": strategy, "repeat_window_ms": 1, "max_repeat_payload_bytes": 1}),
            json!({"strategy": strategy, "repeat_window_ms": 300, "max_repeat_payload_bytes": 32768}),
        ] {
            let budget = datagram(value.clone()).one_shot_budget().unwrap();
            assert_eq!(json!(budget.repeat_window_ms()), value["repeat_window_ms"]);
            let bytes = budget
                .max_repeat_payload_bytes()
                .map(RepeatPayloadLimit::as_bytes);
            assert_eq!(json!(bytes), value["max_repeat_payload_bytes"]);
        }
        reject_invalid_window(strategy);
    }
}
fn reject_invalid_window(strategy: &str) {
    for (field, invalid_values) in [
        ("repeat_window_ms", [0, 301]),
        ("max_repeat_payload_bytes", [0, 32769]),
    ] {
        let mut value = json!({"strategy": strategy});
        value[field] = Value::Null;
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(value.clone()).is_err());
        for invalid in invalid_values {
            value[field] = json!(invalid);
            let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
            assert!(config.to_strategy().is_err());
        }
    }
}
#[test]
fn udp_repeat_delay_is_optional_and_bounded_for_all_repeat_profiles() {
    for strategy in REPEAT_STRATEGIES {
        for value in [
            json!({"strategy": strategy}),
            json!({"strategy": strategy, "repeat_delay_ms": 1}),
            json!({"strategy": strategy, "repeat_delay_ms": 100}),
        ] {
            let delay = datagram(value.clone()).repeat_delay();
            assert_eq!(
                json!(delay.map(RepeatDelay::as_millis)),
                value["repeat_delay_ms"]
            );
        }
        for ms in [0, 101] {
            reject_budget(json!({"strategy":strategy,"repeat_delay_ms":ms}));
        }
        reject_null_delay(strategy);
    }
}
fn reject_null_delay(strategy: &str) {
    assert!(
        serde_json::from_value::<AntiDpiProfileConfig>(
            json!({"strategy": strategy, "repeat_delay_ms": null}),
        )
        .is_err()
    );
}

fn quic_budgets(strategy: &str) -> [(Value, QuicRepeatBudget); 4] {
    [
        (json!({"strategy": strategy}), QuicRepeatBudget::default()),
        (
            json!({"strategy": strategy, "max_initial_datagrams": 1}),
            QuicRepeatBudget::new(1, 300).unwrap(),
        ),
        (
            json!({"strategy": strategy, "repeat_window_ms": 1}),
            QuicRepeatBudget::new(4, 1).unwrap(),
        ),
        (
            json!({"strategy": strategy, "max_initial_datagrams": 3, "repeat_window_ms": 40}),
            QuicRepeatBudget::new(3, 40).unwrap(),
        ),
    ]
}
#[test]
fn quic_repeat_budgets_are_validated_and_defaulted() {
    for strategy in ["quic_initial_repeat", "udp_initial_repeat"] {
        for (input, budget) in quic_budgets(strategy) {
            assert_eq!(datagram(input).quic_repeat_budget(), Some(budget));
        }
        for (field, invalid) in [
            ("max_initial_datagrams", 0),
            ("max_initial_datagrams", 5),
            ("repeat_window_ms", 0),
            ("repeat_window_ms", 301),
        ] {
            let mut input = json!({"strategy": strategy});
            input[field] = json!(invalid);
            let config: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
            assert!(config.to_strategy().is_err());
        }
    }
}

fn valid_payloads(strategy: &str) {
    for limit in [None, Some(1), Some(32_768)] {
        let mut input = json!({"strategy": strategy});
        if let Some(limit) = limit {
            input["max_repeat_payload_bytes"] = json!(limit);
        }
        let budget = datagram(input).quic_repeat_budget().unwrap();
        assert_eq!(
            budget
                .max_repeat_payload_bytes()
                .map(|limit| limit.as_bytes()),
            limit
        );
    }
}
fn reject_payload_ranges(strategy: &str) {
    for invalid in [0, 32_769] {
        let config: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": strategy, "max_repeat_payload_bytes": invalid,
        }))
        .unwrap();
        let error = config.to_strategy().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("max_repeat_payload_bytes must be 1..=32768")
        );
    }
}
fn reject_payload_types(strategy: &str) {
    for invalid in [Value::Null, json!("1"), json!(1.5)] {
        assert!(
            serde_json::from_value::<AntiDpiProfileConfig>(json!({
                "strategy": strategy, "max_repeat_payload_bytes": invalid,
            }))
            .is_err()
        );
    }
}
#[test]
fn quic_repeat_payload_byte_limits_are_validated_and_defaulted() {
    for strategy in ["quic_initial_repeat", "udp_initial_repeat"] {
        valid_payloads(strategy);
        reject_payload_ranges(strategy);
        reject_payload_types(strategy);
    }
    reject_datagram_count();
}
fn reject_datagram_count() {
    for strategy in [
        "discord_discovery_repeat",
        "stun_binding_repeat",
        "wireguard_initiation_repeat",
    ] {
        let error = serde_json::from_value::<AntiDpiProfileConfig>(json!({
            "strategy": strategy, "max_initial_datagrams": 1,
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown field `max_initial_datagrams`")
        );
    }
}

#[test]
fn udp_repeat_copies_are_validated_and_defaulted() {
    for strategy in REPEAT_STRATEGIES {
        for copies in [None, Some(0), Some(1), Some(2), Some(3)] {
            let mut input = json!({"strategy": strategy});
            if let Some(copies) = copies {
                input["repeat_copies"] = json!(copies);
            }
            check_copies(round_trip(input), copies);
        }
    }
}
fn check_copies(config: AntiDpiProfileConfig, copies: Option<u8>) {
    let compiled = config.to_strategy();
    match copies {
        Some(0 | 3) => assert!(
            compiled
                .unwrap_err()
                .to_string()
                .contains("repeat_copies must be 1 or 2")
        ),
        copies => assert_eq!(
            compiled.unwrap().datagram().unwrap().repeat_copies().get(),
            copies.unwrap_or(1)
        ),
    }
}
#[test]
fn udp_discovery_profiles_reject_unknown_settings() {
    for strategy in [
        "discord_discovery_repeat",
        "dtls_client_hello_repeat",
        "stun_binding_repeat",
        "udp_initial_repeat",
        "wireguard_initiation_repeat",
    ] {
        let error = serde_json::from_value::<AntiDpiProfileConfig>(json!({
            "strategy": strategy,
            "copies": 8,
        }))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `copies`"));
    }
}
