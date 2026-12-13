use serde_json::{Value, json};

use super::expand;

#[test]
fn expands_nested_presets_and_selects_one_key_set() {
    let source = json!({
        "version": 1,
        "presets": {
            "vless": {
                "params": {"identity": {"type": "string"}},
                "body": {"type": "vless", "user_id": {"$param": "identity"}}
            },
            "edge": {
                "params": {
                    "identity": {"type": "string"},
                    "site": {"type": "string", "enum": ["primary", "reserve"]}
                },
                "body": {
                    "type": "reality",
                    "public_key": {
                        "$select": {
                            "on": {"$param": "site"},
                            "cases": {"primary": "primary-key", "reserve": "reserve-key"}
                        }
                    },
                    "protocol": {"$use": "vless", "args": {"identity": {"$param": "identity"}}}
                }
            }
        },
        "outbounds": {
            "example": {
                "protocol": {"$use": "edge", "args": {"identity": "fixture", "site": "reserve"}}
            }
        }
    });
    let expanded = expand(&source.to_string()).unwrap();
    assert!(expanded.get("presets").is_none());
    assert_eq!(
        expanded["outbounds"]["example"]["protocol"],
        json!({"type": "reality", "public_key": "reserve-key",
            "protocol": {"type": "vless", "user_id": "fixture"}})
    );
}

#[test]
fn keeps_parameter_types_and_uses_defaults() {
    let result = expand(
        r#"{
        "version": 1,
        "value": {"$use":"fixture"},
        "presets": {"fixture": {
            "params": {"enabled": {"type":"boolean", "default":false}},
            "body": {"enabled":{"$param":"enabled"}}
        }}
    }"#,
    )
    .unwrap();
    assert_eq!(result["value"]["enabled"], Value::Bool(false));
}

#[test]
fn rejects_bad_references_types_and_duplicates() {
    let cases = [
        (r#"{"version":1,"version":1}"#, "duplicate_json_key"),
        (r#"{"version":2}"#, "unsupported_config_version"),
        (
            r#"{"version":1,"presets":{"p":{"params":{"x":{"type":"string","default":null}},"body":{"$param":"x"}}}}"#,
            "invalid_parameter_default",
        ),
        (
            r#"{"version":1,"value":{"$use":"missing"}}"#,
            "unknown_preset",
        ),
        (
            r#"{"version":1,"value":{"$param":"missing"}}"#,
            "unknown_parameter",
        ),
        (
            r#"{"version":1,"value":{"$use":"p","args":{"x":"secret-fixture"}},"presets":{"p":{"params":{"x":{"type":"boolean"}},"body":{"$param":"x"}}}}"#,
            "invalid_preset_argument_type",
        ),
        (
            r#"{"version":1,"value":{"$use":"p"},"presets":{"p":{"params":{"x":{"type":"boolean"}},"body":{"$param":"x"}}}}"#,
            "missing_preset_argument",
        ),
        (
            r#"{"version":1,"value":{"$select":{"on":"a","cases":{"b":1}}}}"#,
            "no_select_case",
        ),
    ];
    for (source, expected) in cases {
        let detail = expand(source).unwrap_err().to_string();
        assert!(detail.starts_with(expected), "{detail}");
        assert!(!detail.contains("secret-fixture"));
    }
}

#[test]
fn rejects_unused_cycles_and_unknown_references_in_unselected_branches() {
    let cycle = expand(
        r#"{"version":1,"presets":{
        "a":{"body":{"$use":"b"}},
        "b":{"body":{"$use":"a"}}
    }}"#,
    )
    .unwrap_err();
    assert!(cycle.to_string().starts_with("preset_cycle_or_call_depth"));
    let branch = expand(
        r#"{
        "version":1,"value":{"$select":{"on":"a","cases":{"a":1,"b":{"$use":"unknown"}}}}
    }"#,
    )
    .unwrap_err();
    assert_eq!(
        branch.to_string(),
        "unknown_preset at /value/$select/cases/b"
    );
}

#[test]
fn stops_exponential_expansion() {
    let mut presets = serde_json::Map::new();
    presets.insert("step0".into(), json!({"body":["end"]}));
    for depth in 1..28 {
        let previous = format!("step{}", depth - 1);
        presets.insert(
            format!("step{depth}"),
            json!({"body":[{"$use":previous},{"$use":previous}]}),
        );
    }
    let source = json!({"version":1,"presets":presets,"value":{"$use":"step27"}});
    assert!(
        expand(&source.to_string())
            .unwrap_err()
            .to_string()
            .contains("expansion_limit")
    );
}
