use super::*;
use crate::rules::{Compiler, Expression, Protocol};
use blazecore_domain::anti_dpi::{HttpHostCase, ProfileStrategies, Strategy, TcpInspectionLimit};
use std::time::Duration;
use tokio::time::Instant;

fn direct() -> ClientChainGroup {
    ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(FailedConnector(
            io::ErrorKind::ConnectionRefused,
        )))],
        vec![],
    )])
}
fn profile() -> ProfileStrategies {
    let profile = Strategy::HttpHostCase(
        HttpHostCase::with_host_options(Some("HOST"), Default::default()).unwrap(),
    );
    ProfileStrategies::single(profile)
}
fn tls_block() -> ConnectRule {
    let predicate = crate::rules::Compiler::default()
        .compile(crate::rules::Expression::Protocol(vec![
            crate::rules::Protocol::Tls,
        ]))
        .unwrap();
    ConnectRule::compiled(predicate, false, ConnectAction::Block)
}
fn named_rules() -> Vec<ConnectRule> {
    vec![
        ConnectRule::new(
            vec![NetLocationMask::from("ordinary.profile.test").unwrap()],
            ConnectAction::new_allow(None, direct()),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("blocked.profile.test").unwrap()],
            ConnectAction::Block,
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("profile.test").unwrap()],
            ConnectAction::new_allow(None, direct().with_anti_dpi(Some(profile()))),
        ),
    ]
}
fn profile_selector(no_resolve: bool) -> ClientProxySelector {
    let ip = crate::rules::Compiler::default()
        .legacy(vec![NetLocationMask::from("192.0.2.0/24").unwrap()])
        .unwrap();
    let mut rules = named_rules();
    rules.extend([
        ConnectRule::compiled(ip, no_resolve, ConnectAction::Block),
        ConnectRule::new(
            vec![NetLocationMask::ANY],
            ConnectAction::new_allow(None, direct()),
        ),
        tls_block(),
    ]);
    ClientProxySelector::new(rules)
}
fn assert_probe(selector: &ClientProxySelector, target: &str, needs_read: bool) {
    let mut prepared = PreparedTcp::new(
        selector,
        NetLocation::from_str(target, None).unwrap(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(prepared.needs_sniff_read(), needs_read, "{target}");
    assert_eq!(
        prepared.take_selected_profile_probe().is_some(),
        target == "profile.test:443",
        "{target}"
    );
}
#[test]
fn tcp_profile_inspection_uses_first_match_when_address_facts_are_known() {
    for no_resolve in [false, true] {
        let selector = profile_selector(no_resolve);
        for (target, needs_read) in [
            ("ORDINARY.PROFILE.TEST.:443", false),
            ("blocked.profile.test:443", false),
            ("profile.test:443", true),
            (TARGET, false),
            ("unresolved.test:443", !no_resolve),
        ] {
            assert_probe(&selector, target, needs_read);
        }
    }
}
#[test]
fn tcp_protocol_rules_still_require_inspection_with_sniff_disabled() {
    let selector = ClientProxySelector::new(vec![tls_block()]);
    let target = NetLocation::from_str(TARGET, None).unwrap();
    let mut prepared = PreparedTcp::new(&selector, target, Vec::new()).unwrap();
    assert!(prepared.needs_sniff_read());
    assert!(prepared.take_selected_profile_probe().is_none());
}

fn conditions() -> [(&'static str, Expression, bool); 7] {
    let target = "profile.test:443";
    let tls = || Expression::Protocol(vec![Protocol::Tls]);
    let matching_name = || Expression::Domain(vec!["profile.test".into()]);
    let ip = || Expression::IpCidr(vec!["192.0.2.0/24".into()]);
    let other_name = Expression::Domain(vec!["other.test".into()]);
    let other_port = Expression::DestinationPort(vec![8443]);
    let mixed = Expression::Protocol(vec![Protocol::Tls, Protocol::Http]);
    [
        (target, Expression::All(vec![tls(), other_name]), false),
        (target, Expression::All(vec![tls(), other_port]), false),
        (TARGET, Expression::All(vec![tls(), ip()]), false),
        (target, Expression::Any(vec![tls(), matching_name()]), false),
        (target, Expression::All(vec![tls(), matching_name()]), true),
        (target, Expression::All(vec![tls(), ip()]), true),
        (target, mixed, true),
    ]
}
#[test]
fn tcp_protocol_inspection_uses_known_destination_facts() {
    for (target, criteria, needs_read) in conditions() {
        let predicate = Compiler::default().compile(criteria.clone()).unwrap();
        let selector = ClientProxySelector::new(vec![ConnectRule::compiled(
            predicate,
            false,
            ConnectAction::Block,
        )]);
        let endpoint = NetLocation::from_str(target, None).unwrap();
        let prepared = PreparedTcp::new(&selector, endpoint, Vec::new()).unwrap();
        assert_eq!(
            prepared.needs_sniff_read(),
            needs_read,
            "{target} {criteria:?}"
        );
    }
}

fn timed_selector(routing_needs_prefix: bool, budget: TcpInspectionBudget) -> ClientProxySelector {
    let mut profiles = profile();
    assert!(profiles.set_tcp_inspection_budget(budget));
    assert!(profiles.set_tcp_inspection_limit(TcpInspectionLimit::from_bytes(8).unwrap()));
    let group = direct().with_anti_dpi(Some(profiles));
    let mut rules = Vec::new();
    if routing_needs_prefix {
        rules.push(tls_block());
    }
    rules.push(ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(None, group),
    ));
    ClientProxySelector::new(rules)
}
async fn assert_budget(
    selector: ClientProxySelector,
    timeout: Duration,
    routing_needs_prefix: bool,
) {
    let target = NetLocation::from_str(TARGET, None).unwrap();
    let (mut client, _peer) = tokio::io::duplex(128);
    let prepared = PreparedTcp::new(&selector, target.clone(), Vec::new()).unwrap();
    let started = Instant::now();
    let inspected = prepared.inspect(&mut client).await.unwrap();
    let elapsed = started.elapsed();
    assert!(inspected.prefix.is_empty());
    assert!(elapsed >= timeout && elapsed < timeout + Duration::from_millis(5));

    let prefix = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();
    let mut prepared = PreparedTcp::new(&selector, target.clone(), prefix.clone()).unwrap();
    assert!(prepared.take_selected_profile_probe().is_none());
    let started = Instant::now();
    let inspected = prepared.inspect(&mut client).await.unwrap();
    assert_eq!(inspected.http_head_fields.is_some(), routing_needs_prefix);
    assert_eq!(inspected.prefix, prefix);
    assert_eq!(started.elapsed(), Duration::ZERO);
}
#[tokio::test(start_paused = true)]
async fn tcp_inspection_wait_uses_selected_budget_and_keeps_routing_default() {
    let budget = TcpInspectionBudget::from_millis(17).unwrap();
    for (routing_needs_prefix, timeout) in [(false, budget.as_duration()), (true, SNIFF_TIMEOUT)] {
        let selector = timed_selector(routing_needs_prefix, budget);
        assert_budget(selector, timeout, routing_needs_prefix).await;
    }
}
