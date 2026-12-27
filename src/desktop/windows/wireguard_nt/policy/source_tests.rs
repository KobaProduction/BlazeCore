use super::*;
fn decision(policy: &Policy, source: std::net::IpAddr, index: u32) -> bool {
    policy
        .rules
        .iter()
        .filter(|r| r.sources && r.layer == Layer::Forward4)
        .filter(|r| {
            r.conditions.iter().all(|c| match (c.field, &c.value) {
                (Field::Source, Value::Prefix(prefix)) => prefix.contains(source),
                (Field::Ingress, Value::U32(expected)) => *expected == index,
                (Field::Compartment, Value::U32(1)) => true,
                _ => false,
            })
        })
        .max_by_key(|r| r.weight)
        .is_some_and(|r| r.permit)
}
#[test]
fn upstream_default_cannot_spoof_city_source_on_another_adapter() {
    let mut policy = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    policy.source_authority("0.0.0.0/0".parse().unwrap(), 7);
    policy.source_authority("10.2.0.0/16".parse().unwrap(), 8);
    assert!(decision(&policy, "198.51.100.1".parse().unwrap(), 7));
    assert!(!decision(&policy, "10.2.1.1".parse().unwrap(), 7));
    assert!(decision(&policy, "10.2.1.1".parse().unwrap(), 8));
    assert!(!decision(&policy, "10.2.1.1".parse().unwrap(), 9));
    let mut sources = std::collections::BTreeMap::new();
    bind_source(&mut sources, "10.2.0.0/16".parse().unwrap(), 7).unwrap();
    assert!(bind_source(&mut sources, "10.2.0.0/16".parse().unwrap(), 8).is_err());
}
