use super::*;
fn host_settings(value: Value) -> HttpHostCase {
    let config: AntiDpiProfileConfig = serde_json::from_value(value).unwrap();
    config.to_strategy().unwrap().http_host_case().unwrap()
}
fn both_forms(prepare: Value) -> [HttpHostCase; 2] {
    [
        prepare.clone(),
        json!({
            "strategy": "tcp_pipeline",
            "prepare": prepare,
            "tcp_write_split": {"first_write_bytes": 4}
        }),
    ]
    .map(host_settings)
}
fn reject_non_boolean(field: &str) {
    for invalid in [Value::Null, json!(1), json!("true")] {
        let input = json!({"strategy":"http_host_case",field:invalid});
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(input).is_err());
    }
}
#[test]
fn http_host_space_move_is_a_boolean_and_conflicts_with_trimming() {
    let prepare = json!({"strategy": "http_host_case", "move_host_space_to_user_agent": true});
    for settings in both_forms(prepare) {
        assert!(settings.move_host_space_to_user_agent());
    }
    let conflict: AntiDpiProfileConfig = serde_json::from_value(json!({
        "strategy": "http_host_case",
        "move_host_space_to_user_agent": true,
        "trim_host_ows": true,
    }))
    .unwrap();
    assert_eq!(
        conflict.to_strategy().unwrap_err().to_string(),
        "move_host_space_to_user_agent conflicts with trim_host_ows",
    );
    reject_non_boolean("move_host_space_to_user_agent");
}
#[test]
fn http_host_trailing_dot_is_an_optional_boolean_in_both_profile_forms() {
    let prepare = json!({"strategy":"http_host_case","host_trailing_dot":true});
    for settings in both_forms(prepare) {
        assert!(settings.host_trailing_dot());
    }
    let disabled = host_settings(
        json!({"strategy":"http_host_case","host_spelling":"HOST","host_trailing_dot":false}),
    );
    assert!(!disabled.host_trailing_dot());
    reject_non_boolean("host_trailing_dot");
}
#[test]
fn http_host_trailing_tab_is_an_optional_boolean_in_both_profile_forms() {
    let prepare = json!({"strategy":"http_host_case","host_trailing_tab":true});
    for settings in both_forms(prepare) {
        assert!(settings.host_trailing_tab());
    }
    let disabled = host_settings(
        json!({"strategy":"http_host_case","host_spelling":"HOST","host_trailing_tab":false}),
    );
    assert!(!disabled.host_trailing_tab());
    reject_non_boolean("host_trailing_tab");
}
#[test]
fn http_host_padding_is_bounded_and_available_in_pipeline_prepare() {
    for bytes in [1, 2048] {
        let prepare = json!({"strategy": "http_host_case", "host_padding_bytes": bytes});
        for settings in both_forms(prepare) {
            assert_eq!(settings.host_padding().unwrap().bytes(), bytes);
        }
    }
    for bytes in [0, 2049] {
        let config: AntiDpiProfileConfig = serde_json::from_value(
            json!({"strategy": "http_host_case", "host_padding_bytes": bytes}),
        )
        .unwrap();
        assert!(config.to_strategy().is_err());
    }
    assert!(
        serde_json::from_value::<AntiDpiProfileConfig>(
            json!({"strategy": "http_host_case", "host_padding_bytes": null}),
        )
        .is_err()
    );
}
