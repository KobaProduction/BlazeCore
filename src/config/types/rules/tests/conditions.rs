use super::*;
use crate::rules::{Compiler, Outcome, Predicate};
use serde_json::{Value, json};

#[test]
fn legacy_masks_keep_scalar_and_list_serialization() {
    for masks in [
        r#""example.com""#,
        r#"["example.com"]"#,
        r#"["example.com", "192.0.2.0/24"]"#,
    ] {
        let rule: RuleConfig = serde_json::from_str(&format!("{{\"masks\": {masks}}}")).unwrap();
        let encoded = serde_json::to_value(&rule).unwrap();
        let expected: serde_json::Value = serde_json::from_str(masks).unwrap();
        assert_eq!(encoded["masks"], expected);
    }
    let default = serde_json::to_value(RuleConfig::default()).unwrap();
    assert_eq!(default["masks"], "0.0.0.0/0");
    check_empty_masks();
}
fn check_empty_masks() {
    let error = serde_json::from_str::<RuleConfig>(
        r#"{
  "masks": [],
  "action": "invalid"
}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("rule expression list cannot be empty"),
        "{error}"
    );
}

#[test]
fn mixed_masks_round_trip_without_reinterpreting_strings() {
    for masks in [
        r#""blocked""#,
        r#"["blocked", {"domain":["exact.example"]}, "192.0.2.0/24"]"#,
        r#"{"all":["blocked", {"not":{"destination_port":[80]}}]}"#,
    ] {
        let rule: RuleConfig = serde_json::from_str(&format!("{{\"masks\": {masks}}}")).unwrap();
        assert!(matches!(rule.action, RuleActionConfig::Allow { .. }));
        let encoded = serde_json::to_string(&rule).unwrap();
        let mut rule: RuleConfig = serde_json::from_str(&encoded).unwrap();
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        let predicate = rule.criteria.compiled.unwrap();
        assert_blocked(&predicate);
    }
}
fn assert_blocked(predicate: &Predicate) {
    assert_eq!(
        predicate.evaluate(Some("child.blocked"), None, 443),
        crate::rules::Outcome::Match
    );
    assert_ne!(
        predicate.evaluate(Some("other.example"), None, 443),
        crate::rules::Outcome::Match
    );
}

const TYPED_RULE: &str = r#"{
  "masks": {
    "all": [
      {
        "domain": [
          "Example.com"
        ]
      },
      {
        "destination_port": [
          443
        ]
      }
    ]
  },
  "no_resolve": true,
  "action": "block"
}"#;
const INVALID_RULES: [&str; 10] = [
    r#"{
  "match": {
    "any_destination": true
  },
  "masks": "example.com"
}"#,
    "{\"rule_sets\": [\"old\"]}",
    "{\"masks\": {\"unknown\": true}}",
    "{\"masks\": {\"domain\": [\"a\"], \"ip_cidr\": [\"::/0\"]}}",
    "{\"masks\": {\"path\": \"a.srs\", \"rule_group\": \"other\"}}",
    "{\"masks\": {\"path\": \"a.srs\", \"fromat\": \"srs\"}}",
    "{\"masks\": {\"path\": \"a.srs\", \"action\": \"block\"}}",
    "{\"masks\": []}",
    "{\"masks\": {\"all\": []}}",
    "{\"masks\": {\"any\": []}}",
];
#[test]
fn typed_rule_round_trip_and_validation() {
    let rule: RuleConfig = serde_json::from_str(TYPED_RULE).unwrap();
    let encoded = serde_json::to_string(&rule).unwrap();
    let mut rule: RuleConfig = serde_json::from_str(&encoded).unwrap();
    rule.compile(&mut crate::rules::Compiler::default())
        .unwrap();
    assert_eq!(
        rule.criteria
            .compiled
            .as_ref()
            .unwrap()
            .evaluate(Some("example.com"), None, 443),
        crate::rules::Outcome::Match
    );
    assert!(serde_json::to_string(&rule).is_err());
    for input in INVALID_RULES {
        assert!(
            serde_json::from_str::<RuleConfig>(input).is_err(),
            "{input}"
        );
    }
}

#[test]
fn conditions_and_masks_share_grammar_and_round_trip_decisions() {
    for expression in expressions() {
        let rules = equivalent_rules(&expression);
        let encoded = canonical(&rules[0]);
        let restored_predicate = restore(&encoded);
        for mut rule in rules {
            assert_eq!(
                serde_json::to_value(&rule).unwrap(),
                encoded,
                "{expression}"
            );
            rule.compile(&mut Compiler::default()).unwrap();
            let predicate = rule.criteria.compiled.unwrap();
            assert_decisions(&predicate, &restored_predicate);
        }
    }
}

fn expressions() -> [Value; 8] {
    [
        json!("example.com:443"),
        json!(["example.com", "192.0.2.0/24"]),
        json!({"masks": ["example.com", "192.0.2.0/24"]}),
        json!({"domain": ["example.com"]}),
        json!({"ip_cidr": ["192.0.2.0/24"]}),
        json!({"all": [{"domain_suffix": ["example.com"]}, {"destination_port": [443]}]}),
        json!(["example.com", {"not": {"destination_port": [80]}}]),
        json!({"all": [
            {"masks": ["example.com", "192.0.2.0/24"]},
            {"any": [{"destination_port": [443]}, {"destination_port_range": ["8000:9000"]}]},
            {"not": {"masks": "excluded.example.com"}}
        ]}),
    ]
}

fn equivalent_rules(expression: &Value) -> Vec<RuleConfig> {
    let mut rules: Vec<RuleConfig> = Vec::new();
    for field in ["conditions", "masks", "mask"] {
        let input = json!({field: expression, "no_resolve": true, "action": "allow",
                "override_address": "127.0.0.1:8080", "client_chain": "outbound"});
        rules.push(serde_json::from_value(input.clone()).unwrap());
        rules.push(serde_json::from_str(&serde_json::to_string(&input).unwrap()).unwrap());
    }
    rules
}

fn canonical(rule: &RuleConfig) -> Value {
    let encoded = serde_json::to_value(rule).unwrap();
    assert_ne!(
        encoded.get("masks").is_some(),
        encoded.get("conditions").is_some()
    );
    assert_eq!(encoded["no_resolve"], true);
    assert_eq!(encoded["override_address"], "127.0.0.1:8080");
    assert_eq!(encoded["client_chains"], json!({"chain": "outbound"}));
    encoded
}
fn restore(encoded: &Value) -> std::sync::Arc<Predicate> {
    let mut restored: RuleConfig =
        serde_json::from_str(&serde_json::to_string(encoded).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), *encoded);
    restored.compile(&mut Compiler::default()).unwrap();
    restored.criteria.compiled.unwrap()
}
fn assert_decisions(predicate: &Predicate, restored_predicate: &Predicate) {
    for name in [
        None,
        Some("example.com"),
        Some("excluded.example.com"),
        Some("other.example"),
    ] {
        compare_addresses(predicate, restored_predicate, name);
    }
}
fn compare_addresses(predicate: &Predicate, restored_predicate: &Predicate, name: Option<&str>) {
    for ip in [
        None,
        Some("192.0.2.1".parse().unwrap()),
        Some("198.51.100.1".parse().unwrap()),
    ] {
        for port in [80, 443, 8080] {
            assert_eq!(
                predicate.evaluate(name, ip, port),
                restored_predicate.evaluate(name, ip, port)
            );
        }
    }
}
#[test]
fn conditions_serialize_address_leaves_explicitly_and_keep_simple_masks_compact() {
    for masks in [json!("example.com"), json!(["example.com", "192.0.2.0/24"])] {
        let rule: RuleConfig =
            serde_json::from_value(json!({"conditions": {"masks": masks}})).unwrap();
        assert_eq!(
            serde_json::to_value(rule).unwrap(),
            json!({"masks": masks, "action": "allow"})
        );
    }
    assert_address_expression();
}
fn assert_address_expression() {
    let mut rule: RuleConfig = serde_json::from_value(json!({"mask": {"all": [
        ["example.com", "192.0.2.0/24"], {"not": "excluded.example.com"}, {"destination_port": [443]}
    ]}, "action": "block"})).unwrap();
    assert_eq!(
        serde_json::to_value(&rule).unwrap(),
        json!({"conditions": {"all": [
        {"masks": ["example.com", "192.0.2.0/24"]}, {"not": {"masks": "excluded.example.com"}},
        {"destination_port": [443]}
    ]}, "action": "block"})
    );
    rule.compile(&mut Compiler::default()).unwrap();
    let predicate = rule.criteria.compiled.as_ref().unwrap();
    assert_address_decisions(predicate);
    assert!(serde_json::to_value(rule).is_err());
}
fn assert_address_decisions(predicate: &Predicate) {
    for (name, ip, port, expected) in [
        (Some("example.com"), None, 443, Outcome::Match),
        (
            None,
            Some("192.0.2.1".parse().unwrap()),
            443,
            Outcome::Match,
        ),
        (Some("excluded.example.com"), None, 443, Outcome::Miss),
        (Some("example.com"), None, 80, Outcome::Miss),
    ] {
        assert_eq!(predicate.evaluate(name, ip, port), expected);
    }
}

#[test]
fn conditions_reject_missing_ambiguous_and_invalid_matchers() {
    let mut invalid = vec![json!({}), json!({"action": "allow"})];
    for field in ["conditions", "masks", "mask"] {
        for value in invalid_matchers() {
            invalid.push(json!({field: value}));
        }
        for source in ["path", "url"] {
            invalid.push(json!({source: "list.srs", field: "example.com"}));
            invalid.push(json!({source: "list.srs", field: null}));
        }
    }
    for input in invalid {
        reject_rule(input);
    }
}
fn invalid_matchers() -> [Value; 14] {
    [
        json!(null),
        json!(false),
        json!([]),
        json!({}),
        json!({"all": []}),
        json!({"any": []}),
        json!({"unknown": true}),
        json!({"masks": []}),
        json!({"masks": null}),
        json!({"masks": false}),
        json!({"masks": {"domain": ["example.com"]}}),
        json!({"masks": ["example.com", {"destination_port": [443]}]}),
        json!({"masks": "example.com", "destination_port": [443]}),
        json!({"domain": ["example.com"], "action": "block"}),
    ]
}
fn reject_rule(input: Value) {
    assert!(
        serde_json::from_value::<RuleConfig>(input.clone()).is_err(),
        "{input}"
    );
    assert!(
        serde_json::from_str::<RuleConfig>(&serde_json::to_string(&input).unwrap()).is_err(),
        "{input}"
    );
}

#[test]
fn conditions_field_diagnostics_identify_conflicting_spellings() {
    for field in ["conditions", "masks", "mask"] {
        for other in ["conditions", "masks", "mask"] {
            if field == other {
                continue;
            }
            for value in [json!("example.com"), json!(null)] {
                let input = json!({field: "example.com", other: value});
                assert_conflict(input);
            }
        }
    }
}
fn assert_conflict(input: Value) {
    let errors = [
        serde_json::from_value::<RuleConfig>(input.clone())
            .unwrap_err()
            .to_string(),
        serde_json::from_str::<RuleConfig>(&serde_json::to_string(&input).unwrap())
            .unwrap_err()
            .to_string(),
    ];
    for error in errors {
        assert!(
            error.contains("a rule must specify only one of conditions, masks, or mask"),
            "{input}: {error}"
        );
    }
}
