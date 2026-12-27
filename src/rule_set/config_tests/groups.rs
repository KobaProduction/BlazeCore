use super::*;
use crate::config::ValidatedConfigs;
pub(super) fn union() {
    let dir = tempfile::tempdir().unwrap();
    write_domains(&dir.path().join("a.json"), "a.example");
    write_domains(&dir.path().join("b.json"), "b.example");
    let validated = union_fixture(dir.path());
    assert_eq!(
        validated.reload_files,
        [dir.path().join("a.json"), dir.path().join("b.json")]
    );
    check_order(&validated);
}
fn union_fixture(dir: &Path) -> ValidatedConfigs {
    compile(
        json!([
            {"rule_source_group": "files", "rules": ["a.json", {"path": "b.json"}]},
            {"rule_group": "policies", "rules": [
                {"masks": {"rule_source_group": "files"}, "action": "block"},
                {"masks": "0.0.0.0/0"}
            ]},
            server([json!("policies"), json!({"masks": {"all": [
                {"path": "a.json"}, {"destination_port": [443]}
            ]}})].into()),
        ]),
        &dir.join("config.json"),
    )
    .unwrap()
}
fn check_order(validated: &ValidatedConfigs) {
    let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!("expected server")
    };
    let rules: Vec<_> = server.rules.iter().collect();
    assert_eq!(rules.len(), 3);
    assert!(matches!(
        rules[0].action,
        crate::config::ResolvedRuleActionConfig::Block
    ));
    assert!(matches!(
        rules[1].action,
        crate::config::ResolvedRuleActionConfig::Allow { .. }
    ));
    check_union(rules[0].criteria.compiled.as_ref().unwrap());
    check_inline(rules[2].criteria.compiled.as_ref().unwrap());
}
fn check_union(union: &Predicate) {
    for name in ["a.example", "b.example"] {
        assert_eq!(union.evaluate(Some(name), None, 80), Outcome::Match);
    }
    assert_eq!(
        union.evaluate(Some("other.example"), None, 80),
        Outcome::Miss
    );
}
fn check_inline(inline: &Predicate) {
    assert_eq!(
        inline.evaluate(Some("a.example"), None, 443),
        Outcome::Match
    );
    assert_eq!(inline.evaluate(Some("a.example"), None, 80), Outcome::Miss);
}

pub(super) fn forward() {
    let dir = tempfile::tempdir().unwrap();
    let validated = forward_fixture(dir.path());
    check_forward(&validated);
    reject_cycles(dir.path());
}
fn forward_fixture(dir: &Path) -> ValidatedConfigs {
    compile(
        json!([
            {"rule_source_group": "outer", "rules": [
                {"rule_source_group": "inner"}, {"domain": ["other.example"]}
            ]},
            {"rule_source_group": "inner", "rules": [{"all": [
                {"domain_suffix": ["example.com"]},
                {"destination_port": [443]},
                {"not": {"domain": ["except.example.com"]}}
            ]}]},
            server(json!([{"masks": {"rule_source_group": "outer"}, "action": "block"}]))
        ]),
        &dir.join("config.json"),
    )
    .unwrap()
}
fn check_forward(validated: &ValidatedConfigs) {
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let rule = server.rules.iter().next().unwrap();
    let predicate = rule.criteria.compiled.as_ref().unwrap();
    for (name, port, expected) in [
        ("example.com", 443, Outcome::Match),
        ("sub.example.com", 80, Outcome::Miss),
        ("except.example.com", 443, Outcome::Miss),
        ("other.example", 80, Outcome::Match),
    ] {
        assert_eq!(predicate.evaluate(Some(name), None, port), expected);
    }
}
fn reject_cycles(dir: &Path) {
    for rules in [
        json!([{"rule_source_group": "cycle"}]),
        json!([{"not": {"rule_source_group": "cycle"}}]),
    ] {
        assert!(
            compile(
                json!([{"rule_source_group": "cycle", "rules": rules}]),
                &dir.join("config.json")
            )
            .err()
            .unwrap()
            .to_string()
            .contains("cyclic")
        );
    }
}
pub(super) fn flat() {
    let dir = tempfile::tempdir().unwrap();
    write_domains(&dir.path().join("list.json"), "example.com");
    compile(
        json!([
            {"rule_group": "policy", "rules": [{"path": "list.json", "action": "block"}]},
            server(json!("policy"))
        ]),
        &dir.path().join("config.json"),
    )
    .unwrap();
    reject_flat();
}
fn reject_flat() {
    for value in [
        json!({"path": "list.json", "masks": {"domain": ["example.com"]}}),
        json!({"path": "list.json", "mask": "example.com"}),
        json!({"path": "list.json", "conditions": {"domain": ["example.com"]}}),
        json!({"path": "list.json", "typo": true}),
    ] {
        assert!(serde_json::from_value::<RuleConfig>(value).is_err());
    }
    assert!(
        serde_json::from_value::<Vec<Config>>(json!([
            {"rule_group": "old", "rules": ["list.json"]}
        ]))
        .is_err()
    );
}

pub(super) fn depth() {
    for reversed in [false, true] {
        check_reversed(reversed);
    }
    check_depth();
}
fn check_reversed(reversed: bool) {
    let mut groups: Vec<_> = (0..101)
        .map(|i| {
            json!({"rule_source_group": format!("g{i}"), "rules": [
                if i == 100 { json!({"domain": ["example.com"]}) }
                else { json!({"rule_source_group": format!("g{}", i+1)}) }
            ]})
        })
        .collect();
    if reversed {
        groups.reverse();
    }
    assert!(
        create_server_configs(serde_json::from_value(json!(groups)).unwrap())
            .err()
            .unwrap()
            .to_string()
            .contains("100 levels")
    );
}
fn check_depth() {
    let nested = (0..100).fold(
        json!({"rule_source_group": "group"}),
        |child, _| json!({"not": child}),
    );
    let configs = serde_json::from_value(json!([
        {"rule_source_group": "group", "rules": [{"domain": ["example.com"]}]},
        server(json!([{"masks": nested}]))
    ]))
    .unwrap();
    assert!(
        create_server_configs(configs)
            .err()
            .unwrap()
            .to_string()
            .contains("100 levels")
    );
}

pub(super) fn work() {
    check_expansion();
    check_copies();
    check_locations();
}
fn groups(levels: usize) -> Vec<Value> {
    let mut configs =
        vec![json!({"rule_source_group": "g0", "rules": [{"ip_cidr": ["192.0.2.0/24"]}]})];
    for level in 1..=levels {
        let child = json!({"rule_source_group": format!("g{}", level - 1)});
        configs.push(
            json!({"rule_source_group": format!("g{level}"), "rules": [child.clone(), child]}),
        );
    }
    configs
}
fn check_expansion() {
    for reversed in [false, true] {
        let mut configs = groups(40);
        if reversed {
            configs.reverse();
        }
        configs.push(server(
            json!([{"masks": {"rule_source_group": "g40"}, "action": "block"}]),
        ));
        let error = create_server_configs(serde_json::from_value(json!(configs)).unwrap())
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("expanded rule evaluation budget"),
            "{error}"
        );
    }
}
fn check_copies() {
    for copies in [1, 32] {
        let mut configs = groups(16);
        configs.push(server(json!([{"masks": {"any": vec![json!({"rule_source_group": "g16"}); copies]}, "action": "block"}])));
        let result = create_server_configs(serde_json::from_value(json!(configs)).unwrap());
        if copies == 1 {
            check_predicate(result.unwrap());
        } else {
            assert_budget(result.err().unwrap());
        }
    }
}
fn check_predicate(validated: ValidatedConfigs) {
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let rule = server.rules.iter().next().unwrap();
    let predicate = rule.criteria.compiled.as_ref().unwrap();
    assert!(!predicate.has_no_resolve_ip());
    assert_eq!(
        predicate.evaluate(None, Some("198.51.100.1".parse().unwrap()), 80),
        Outcome::Miss
    );
}
fn assert_budget(error: io::Error) {
    assert!(
        error
            .to_string()
            .contains("expanded rule evaluation budget"),
        "{error}"
    );
}
fn check_locations() {
    for copies in [1, 32] {
        let references = json!(vec!["p"; copies]);
        let mut websocket = server(json!([]));
        websocket["protocol"] = json!({"type": "websocket", "targets": [{
            "protocol": {"type": "socks"}, "override_rules": references
        }]});
        for destination in [
            server(references.clone()),
            json!({"device_name": "tun-test", "address": "10.0.0.1", "netmask": "255.255.255.0", "rules": references}),
            websocket,
        ] {
            check_destination(destination, copies);
        }
    }
}
fn check_destination(destination: Value, copies: usize) {
    let mut configs = groups(16);
    configs.push(json!({"rule_group": "p", "rules": [{
        "masks": {"rule_source_group": "g16"}, "action": "block"
    }]}));
    configs.push(destination);
    let result = create_server_configs(serde_json::from_value(json!(configs)).unwrap());
    if copies == 1 {
        assert!(result.is_ok(), "{}", result.err().unwrap());
    } else {
        assert_budget(result.err().unwrap());
    }
}
