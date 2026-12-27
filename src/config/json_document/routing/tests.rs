use super::*;
use DomainStrategy::*;

#[test]
fn domain_strategy_has_xray_defaults_and_case_insensitive_names() {
    for (input, expected) in [
        (None, AsIs),
        (Some("AsIs"), AsIs),
        (Some("Unknown"), AsIs),
        (Some("IPIfNonMatch"), IpIfNonMatch),
        (Some("ipondemand"), IpOnDemand),
    ] {
        assert_eq!(domain_strategy(input), expected);
    }
}

#[test]
fn only_the_outer_default_is_deferred_during_json_lowering() {
    let reject = json!({"type":"reject"});
    let nested = json!({"default":reject, "domain_strategy":"IPOnDemand"});
    let main = json!({
        "domain_strategy":"IPIfNonMatch",
        "rules":["nested","block-all"],
        "default":reject,
    });
    let groups = BTreeMap::from([("main".into(), main), ("nested".into(), nested)]);
    let origins = BTreeMap::new();
    let configs = Lowerer::new(&origins)
        .compile_policies(&read_policies(groups).unwrap(), &BTreeSet::new())
        .unwrap();
    let Config::RuleConfigGroup(group) = configs.into_iter().next().unwrap() else {
        panic!("expected a rule group")
    };
    let rules = group.rules.into_vec();
    let markers: Vec<_> = rules.iter().map(|r| r.criteria.policy_default).collect();
    assert_eq!(markers, [None, None, Some(IpIfNonMatch)]);
}
