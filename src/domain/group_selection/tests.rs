use super::*;
const TCP: ChainCapabilities = ChainCapabilities {
    udp: false,
    direct_only: false,
    may_direct: false,
};
const UDP: ChainCapabilities = ChainCapabilities { udp: true, ..TCP };
const DIRECT: ChainCapabilities = ChainCapabilities {
    udp: true,
    direct_only: true,
    may_direct: true,
};

#[test]
fn empty_group_is_rejected() {
    assert_eq!(GroupPlan::new([]).unwrap_err(), GroupError::Empty);
}
#[test]
fn order_and_udp_subset_are_stable() {
    let plan = GroupPlan::new([TCP, DIRECT, UDP]).unwrap();
    assert_eq!(plan.udp_indices(), [1, 2]);
    for ticket in 0..6 {
        assert_eq!(plan.index(Purpose::Tcp, ticket), ticket as usize % 3);
        assert_eq!(
            plan.index(Purpose::Udp, ticket),
            [1, 2][ticket as usize % 2]
        );
    }
    assert!(!plan.direct_only());
    assert!(plan.may_direct());
}
#[test]
fn unsupported_purposes_fail_preflight() {
    let plan = GroupPlan::new([TCP]).unwrap();
    assert_eq!(plan.preflight(Purpose::Tcp), Ok(()));
    assert_eq!(
        plan.preflight(Purpose::Udp),
        Err(GroupError::UnsupportedUdp)
    );
    assert_eq!(
        plan.preflight(Purpose::DnsDirectInterface),
        Err(GroupError::DnsRequiresDirect)
    );
}
#[test]
fn dns_uses_all_direct_alternatives_and_the_udp_cursor() {
    let plan = GroupPlan::new([DIRECT, DIRECT, DIRECT]).unwrap();
    assert!(plan.direct_only());
    assert_eq!(plan.preflight(Purpose::DnsDirectInterface), Ok(()));
    assert_eq!(Purpose::DnsDirectInterface.cursor(), Cursor::Udp);
    assert_eq!(Purpose::Udp.cursor(), Cursor::Udp);
    assert_eq!(Purpose::Tcp.cursor(), Cursor::Tcp);
    for ticket in 0..6 {
        assert_eq!(
            plan.index(Purpose::DnsDirectInterface, ticket),
            ticket as usize % 3
        );
    }
}
#[test]
fn maximum_u32_ticket_is_mapped_before_external_counter_wraps() {
    let plan = GroupPlan::new([DIRECT, DIRECT, DIRECT]).unwrap();
    assert_eq!(plan.index(Purpose::Tcp, u32::MAX), u32::MAX as usize % 3);
    assert_eq!(plan.index(Purpose::Udp, u32::MAX), u32::MAX as usize % 3);
    assert_eq!(plan.index(Purpose::Tcp, u32::MAX.wrapping_add(1)), 0);
}
