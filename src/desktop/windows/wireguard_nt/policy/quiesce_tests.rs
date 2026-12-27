use super::*;
#[test]
fn same_prefix_foreign_peer_cannot_use_quiesced_native_ingress_or_egress() {
    let mut policy = Policy {
        rules: vec![],
        quiesce: vec![],
        ports: vec![],
    };
    policy.forward(
        3,
        7,
        "10.1.0.0/16".parse().unwrap(),
        "10.2.0.0/16".parse().unwrap(),
        BridgeDefault::Neither,
    );
    policy.quiesce_interface(7, 3);
    assert_eq!(policy.quiesce.len(), 8);
    check_conditions(&policy);
    check_fields(&policy);
}
fn check_conditions(policy: &Policy) {
    for q in &policy.quiesce {
        assert!(!q.permit);
        q.validate().unwrap();
        assert!(q.weight > policy.rules.iter().map(|r| r.weight).max().unwrap());
        assert!(!q.conditions.iter().any(|c| matches!(
            c.field,
            Field::Protocol | Field::LocalPort | Field::RemotePort
        )));
    }
}
fn check_fields(policy: &Policy) {
    for field in [
        Field::NextHop,
        Field::Arrival,
        Field::Ingress,
        Field::Egress,
    ] {
        assert!(
            policy
                .quiesce
                .iter()
                .any(|r| r.conditions.iter().any(|c| c.field == field))
        );
    }
}
