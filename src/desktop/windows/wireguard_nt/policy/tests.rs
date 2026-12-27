use super::*;
#[test]
fn reservation_is_never_an_unqualified_process_or_udp_permit() {
    let mut p = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    p.reserve(51820);
    for r in p.rules.iter().filter(|r| r.permit) {
        for field in [
            Field::App,
            Field::Service,
            Field::Protocol,
            Field::LocalPort,
        ] {
            assert!(r.conditions.iter().any(|c| c.field == field));
        }
    }
}
#[test]
fn forwarding_uses_actual_egress_and_has_no_crypto_exception() {
    let mut p = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    p.forward(
        3,
        7,
        "10.1.0.0/16".parse().unwrap(),
        "10.2.0.0/16".parse().unwrap(),
        BridgeDefault::Neither,
    );
    let r = p.rules.iter().find(|r| r.permit && !r.sources).unwrap();
    assert!(r.conditions.contains(&c(Field::Egress, Value::U64(7))));
    assert!(!r.conditions.iter().any(|c| matches!(
        c.field,
        Field::Protocol | Field::LocalPort | Field::RemotePort
    )));
    assert!(p.rules.iter().any(|r| r.sources && !r.permit));
}
#[test]
fn default_bridge_rules_scope_replies_and_do_not_block_other_forwarding() {
    let mut policy = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    let default = "0.0.0.0/0".parse().unwrap();
    let site = "10.1.0.0/16".parse().unwrap();
    policy.forward(3, 8, site, default, BridgeDefault::Egress);
    policy.forward(4, 7, default, site, BridgeDefault::Ingress);

    assert_default(&policy, default);
    assert_reply(&policy, site);
    for rule in &policy.rules {
        rule.validate().unwrap();
    }
}
fn assert_default(policy: &Policy, default: IpNetwork) {
    let default_target = c(Field::Destination, Value::Prefix(default));
    let bridge = c(Field::Egress, Value::U64(8));
    let deny_default = policy
        .rules
        .iter()
        .find(|rule| !rule.permit && rule.conditions.contains(&default_target))
        .unwrap();
    assert!(deny_default.conditions.contains(&bridge));
}
fn assert_reply(policy: &Policy, site: IpNetwork) {
    let reply_target = c(Field::Destination, Value::Prefix(site));
    let native = c(Field::Egress, Value::U64(7));
    let reply = policy
        .rules
        .iter()
        .find(|rule| rule.sources && rule.permit)
        .unwrap();
    assert!(reply.conditions.contains(&reply_target));
    assert!(reply.conditions.contains(&native));
    assert!(reply.conditions.contains(&c(Field::Ingress, Value::U32(4))));
}
#[test]
fn longest_prefix_authority_precedes_default_allow() {
    let mut p = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    p.local("0.0.0.0/0".parse().unwrap(), 7);
    p.local("10.2.0.0/16".parse().unwrap(), 8);
    assert!(p.rules[5].weight > p.rules[0].weight);
    assert!(
        p.rules
            .iter()
            .filter(|r| r.layer == Layer::Connect4 && r.permit)
            .all(|r| r.conditions.iter().any(|c| c.field == Field::NextHop))
    );
}
