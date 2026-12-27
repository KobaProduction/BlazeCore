use super::*;
use serde_json::json;

const POLICIES: [&str; 3] = [
    r#"{
  "rule_group": "policies",
  "rules": [
    {
      "masks": "example.com"
    }
  ]
}"#,
    r#"{
  "rule_group": "policies",
  "rule": {
    "mask": "example.com",
    "action": "block"
  }
}"#,
    r#"{
  "rule_group": "policies",
  "rules": [
    {
      "conditions": {
        "masks": "example.com"
      },
      "action": "block"
    }
  ]
}"#,
];
const SOURCES: [&str; 6] = [
    r#"{
  "rule_source_group": "files",
  "rules": [
    "a.srs",
    {
      "path": "b",
      "format": "srs"
    }
  ]
}"#,
    r#"{
  "rule_source_group": "files",
  "rule": "a.srs"
}"#,
    r#"{
  "rule_source_group": "files",
  "rule": [
    {
      "domain": [
        "example.com"
      ]
    },
    {
      "path": "b",
      "format": "srs"
    }
  ]
}"#,
    r#"{
  "rule_source_group": "files",
  "rules": {
    "all": [
      {
        "domain_suffix": [
          "example.com"
        ]
      },
      {
        "destination_port": [
          443
        ]
      }
    ]
  }
}"#,
    r#"{
  "rule_source_group": "files",
  "rules": [
    "a.srs",
    {
      "masks": "example.com"
    }
  ]
}"#,
    r#"{
  "rule_source_group": "files",
  "rules": [
    {
      "rule_source_group": "other"
    }
  ]
}"#,
];
const BAD_SOURCES: [(&str, &str); 6] = [
    ("[]", "cannot be empty"),
    (
        r#"["a.srs", {"conditions": "example.com"}]"#,
        "unknown rule predicate",
    ),
    (
        r#"[{"domain": ["example.com"], "action": "block"}]"#,
        "exactly one predicate",
    ),
    (
        r#"[{"path": "a.srs", "action": "block"}]"#,
        "unknown field `action`",
    ),
    (
        r#"[{"path": "a.srs", "fromat": "srs"}]"#,
        "unknown field `fromat`",
    ),
    (
        r#"[{"rule_group": "other"}]"#,
        "use {rule_source_group: name}",
    ),
];
#[test]
fn policy_and_source_groups_are_explicit_and_roundtrip() {
    for json in POLICIES {
        let group: RuleConfigGroup = serde_json::from_str(json).unwrap();
        assert!(group.rules.iter().next().is_some());
        let encoded = serde_json::to_string(&group).unwrap();
        let group: RuleConfigGroup = serde_json::from_str(&encoded).unwrap();
        assert!(group.rules.iter().next().is_some());
    }
    for json in SOURCES {
        let group: RuleSourceGroup = serde_json::from_str(json).unwrap();
        assert!(!group.rules.is_empty());
        let encoded = serde_json::to_string(&group).unwrap();
        let group: RuleSourceGroup = serde_json::from_str(&encoded).unwrap();
        assert!(!group.rules.is_empty());
    }
    reject_invalid_sources();
}
fn reject_invalid_sources() {
    for (rules, error) in BAD_SOURCES {
        let result = serde_json::from_str::<RuleSourceGroup>(&format!(
            r#"{{
  "rule_source_group": "x",
  "rules": {rules}
}}"#
        ));
        assert!(result.unwrap_err().to_string().contains(error), "{rules}");
    }
    let error = serde_json::from_str::<Config>(
        r#"{
  "rule_set": "old",
  "path": "a.srs"
}"#,
    )
    .unwrap_err();
    assert!(error.to_string().contains("replaced by rule_source_group"));
}

const ADDRESS_GROUP: &str = r#"{
  "rule_source_group": "addresses",
  "rules": {
    "masks": "example.com"
  }
}"#;
#[test]
fn source_group_mask_leaf_round_trips_without_becoming_a_file() {
    use crate::rules::{Compiler, Outcome};
    let group: RuleSourceGroup = serde_json::from_str(ADDRESS_GROUP).unwrap();
    let encoded = serde_json::to_value(&group).unwrap();
    assert_eq!(
        encoded["rules"][0],
        serde_json::json!({"masks": "example.com"})
    );
    let group: RuleSourceGroup = serde_json::from_value(encoded).unwrap();
    let predicate = Compiler::default()
        .compile(group.rules.into_iter().next().unwrap())
        .unwrap();
    assert_eq!(
        predicate.evaluate(Some("sub.example.com"), None, 443),
        Outcome::Match
    );
    assert_eq!(
        predicate.evaluate(Some("other.example"), None, 443),
        Outcome::Miss
    );
}

#[test]
fn policy_group_errors_identify_the_invalid_rule() {
    for (rules, expected) in invalid_policies() {
        let document = json!({
            "version": 1,
            "rule_sets": {"policies": {"type": "rules", "rules": rules}}
        });
        let error = crate::config::load_config_str(&document.to_string())
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{rules}: {error}");
    }
    assert_route_action();
}
fn invalid_policies() -> [(serde_json::Value, &'static str); 4] {
    [
        (
            json!([{"match": "example.com", "acton": {"type": "reject"}}]),
            "invalid_config_field at /rule_sets/policies/rules/0",
        ),
        (
            json!([true]),
            "invalid_config_field at /rule_sets/policies/rules/0",
        ),
        (json!([]), "invalid_routing_policy at /rule_sets/policies"),
        (
            json!(["a.srs"]),
            "unknown_routing_policy at /rule_sets/policies/rules/0",
        ),
    ]
}
fn assert_route_action() {
    let document = json!({
        "version": 1,
        "rule_sets": {
            "policies": {
                "type": "rules",
                "rules": [{"match": {"path": "a.srs"}, "action": {"type": "route", "target": "direct"}}]
            }
        }
    });
    let groups = crate::config::load_config_str(&document.to_string()).unwrap();
    let [Config::RuleConfigGroup(group)] = groups.as_slice() else {
        panic!("expected the named policy rule set");
    };
    assert!(matches!(
        group.rules.iter().next().unwrap().action,
        RuleActionConfig::Allow { .. }
    ));
}
