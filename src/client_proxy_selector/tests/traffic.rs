use super::*;
use crate::rules::{Expression, Network, Protocol};
use std::sync::atomic::{AtomicUsize, Ordering};
#[derive(Debug, Default)]
struct Lookup(AtomicUsize);
impl Resolver for Lookup {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        assert_eq!(location.to_string(), "unresolved.example:443");
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(vec!["192.0.2.9:443".parse().unwrap()]) })
    }
}
const NAME: &str = "unresolved.example:443";
fn classified(protocol: Protocol) -> Traffic {
    Traffic {
        network: Network::Udp,
        protocol: Some(protocol),
    }
}
fn samples() -> [Traffic; 4] {
    [
        Traffic::TCP,
        Traffic::UDP,
        classified(Protocol::Stun),
        classified(Protocol::Dtls),
    ]
}
async fn permits(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    traffic: Traffic,
) -> bool {
    let mut target = prepared(selector, NAME);
    target.traffic = traffic;
    let routed = selector
        .judge_prepared(target, None, resolver)
        .await
        .unwrap();
    matches!(routed.decision, ConnectDecision::Allow { .. })
}
#[tokio::test]
async fn network_conditions_match_tcp_and_transport_alternatives() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    for (condition, tcp_allowed, udp_allowed) in [
        (serde_json::json!({"network": "tcp"}), true, false),
        (serde_json::json!({"network": "udp"}), false, true),
        (serde_json::json!({"network": ["tcp", "udp"]}), true, true),
    ] {
        let selector = network_selector(condition);
        assert!(!selector.is_cache_enabled());
        assert_eq!(
            permits(&selector, &resolver, Traffic::TCP).await,
            tcp_allowed
        );
        assert_eq!(
            permits(&selector, &resolver, Traffic::UDP).await,
            udp_allowed
        );
    }
}

#[tokio::test]
async fn udp_protocol_notes_require_classification() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let registry = FlowRegistry::new(true);
    for protocol_rules in [false, true] {
        let selector = note_selector(protocol_rules);
        for traffic in samples() {
            let notes = registry.start_notes().unwrap();
            let mut target = prepared(&selector, NAME);
            target.traffic = traffic;
            selector
                .judge_prepared_with_notes(target, None, &resolver, Some(&notes))
                .await
                .unwrap();
            check_notes(&notes, traffic, protocol_rules);
        }
    }
}
fn note_selector(protocol_rules: bool) -> ClientProxySelector {
    let condition = if protocol_rules {
        Expression::Protocol(vec![Protocol::Stun, Protocol::Dtls])
    } else {
        Expression::Network(vec![Network::Udp])
    };
    let predicate = Compiler::default().compile(condition).unwrap();
    ClientProxySelector::new(vec![ConnectRule::compiled(
        predicate,
        false,
        ConnectAction::Block,
    )])
}
fn check_notes(notes: &ConnectionNotes, traffic: Traffic, protocol_rules: bool) {
    let snapshot = serde_json::to_value(notes.snapshot()).unwrap();
    let messages: Vec<_> = snapshot
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|note| note["text"].as_str())
        .filter(|text| text.starts_with("UDP protocol "))
        .collect();
    if protocol_rules && traffic.network == Network::Udp {
        let protocol = traffic.protocol.map_or("unknown", Protocol::as_str);
        assert_eq!(messages, [format!("UDP protocol {protocol}")]);
    } else {
        assert!(
            messages.is_empty(),
            "classification was not enabled for {traffic:?}"
        );
    }
}
#[tokio::test]
async fn traffic_rules_do_not_share_destination_cache_or_resolve_on_network_miss() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    for condition in [
        serde_json::json!({"network": "udp"}),
        serde_json::json!({"protocol": "stun"}),
        serde_json::json!({"not": {"not": {"protocol": "stun"}}}),
    ] {
        let selector = traffic_selector(condition.clone());
        assert!(!selector.is_cache_enabled());
        assert_eq!(
            selector.has_protocol_rules(),
            condition.get("network").is_none()
        );
        for _ in 0..2 {
            verify_samples(&selector, &resolver, condition.get("network").is_some()).await;
        }
        assert_eq!(selector.cache_size(), 0);
    }
    network_miss(&resolver).await;
}
fn network_selector(condition: serde_json::Value) -> ClientProxySelector {
    let mut rule = allow_rule(vec!["0.0.0.0/0"]);
    rule.predicate = Compiler::default()
        .compile(Expression::from_config(condition).unwrap())
        .unwrap();
    ClientProxySelector::with_options(vec![rule], true)
}
async fn verify_samples(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    network: bool,
) {
    for traffic in samples() {
        let blocked = if network {
            traffic.network == Network::Udp
        } else {
            traffic.protocol == Some(Protocol::Stun)
        };
        assert_eq!(!permits(selector, resolver, traffic).await, blocked);
    }
}
fn traffic_selector(condition: serde_json::Value) -> ClientProxySelector {
    let mut compiler = Compiler::default();
    compiler.groups.register(
        "traffic".into(),
        Expression::from_config(condition).unwrap(),
    );
    let predicate = compiler
        .compile(Expression::RuleSourceGroup("traffic".into()))
        .unwrap();
    ClientProxySelector::with_options(
        vec![
            ConnectRule::compiled(predicate, false, ConnectAction::Block),
            allow_rule(vec!["0.0.0.0/0"]),
        ],
        true,
    )
}
async fn network_miss(resolver: &Arc<dyn Resolver>) {
    let predicate = Compiler::default()
        .compile(
            Expression::from_config(
                serde_json::json!({"all": [{"ip_cidr": ["10.0.0.0/8"]}, {"network": "udp"}]}),
            )
            .unwrap(),
        )
        .unwrap();
    let selector = ClientProxySelector::new(vec![
        ConnectRule::compiled(predicate, false, ConnectAction::Block),
        allow_rule(vec!["0.0.0.0/0"]),
    ]);
    allowed(
        &selector,
        resolver,
        NetLocation::from_str(NAME, None).unwrap(),
    )
    .await;
}
#[tokio::test]
async fn protocol_match_survives_dns_reevaluation_and_misses_skip_resolution() {
    let mut rule = allow_rule(vec!["0.0.0.0/0"]);
    rule.predicate = Compiler::default()
        .compile(Expression::All(vec![
            Expression::IpCidr(vec!["192.0.2.0/24".into()]),
            Expression::Network(vec![Network::Udp]),
            Expression::Protocol(vec![Protocol::Stun]),
        ]))
        .unwrap();
    let selector = ClientProxySelector::with_options(vec![rule], true);
    for traffic in samples() {
        let expected = traffic.protocol == Some(Protocol::Stun);
        lookup_case(&selector, traffic, expected).await;
    }
}
async fn lookup_case(selector: &ClientProxySelector, traffic: Traffic, allowed: bool) {
    let lookup = Arc::new(Lookup::default());
    let resolver: Arc<dyn Resolver> = lookup.clone();
    let mut target = prepared(selector, "unresolved.example:443");
    target.traffic = traffic;
    let routed = selector
        .judge_prepared(target, None, &resolver)
        .await
        .unwrap();
    assert_eq!(lookup.0.load(Ordering::Relaxed), usize::from(allowed));
    assert_eq!(
        matches!(routed.decision, ConnectDecision::Allow { .. }),
        allowed
    );
    check_location(routed.decision);
}
fn check_location(decision: ConnectDecision<'_>) {
    if let ConnectDecision::Allow {
        remote_location, ..
    } = decision
    {
        assert_eq!(
            remote_location.location().to_string(),
            "unresolved.example:443"
        );
        assert_eq!(
            remote_location.resolved_addr(),
            Some("192.0.2.9:443".parse().unwrap())
        );
    }
}
#[tokio::test]
async fn same_policy_can_avoid_dns_but_later_policy_cannot() {
    let no_dns: Arc<dyn Resolver> = Arc::new(NoDns);
    let location = NetLocation::from_str("allowed.example:443", None).unwrap();
    let selector =
        ClientProxySelector::new(vec![allow_rule(vec!["10.0.0.0/8", "allowed.example"])]);
    allowed(&selector, &no_dns, location.clone()).await;
    let selector = ClientProxySelector::new(vec![
        block_rule(vec!["10.0.0.0/8"]),
        allow_rule(vec!["allowed.example"]),
    ]);
    assert!(
        selector
            .judge(location.into(), &mock_resolver())
            .await
            .is_err()
    );
}
fn no_resolve(expression: Expression) -> ClientProxySelector {
    let predicate = Compiler::default().compile(expression).unwrap();
    ClientProxySelector::with_options(
        vec![
            ConnectRule::compiled(predicate, true, ConnectAction::Block),
            allow_rule(vec!["0.0.0.0/0"]),
        ],
        true,
    )
}
fn private() -> Expression {
    Expression::IpCidr(vec!["10.0.0.0/8".into()])
}
#[tokio::test]
async fn no_resolve_negation_uses_known_ips_not_unavailable_facts() {
    let selector = no_resolve(Expression::Not(Box::new(private())));
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let name = NetLocation::from_str("unresolved.example:443", None).unwrap();
    allowed(&selector, &resolver, name.clone()).await;
    let known = ResolvedLocation::with_resolved(name, "192.0.2.1:443".parse().unwrap());
    assert!(matches!(
        selector.judge(known, &resolver).await.unwrap(),
        ConnectDecision::Block
    ));
    assert_eq!(selector.cache_size(), 0);
}

#[tokio::test]
async fn ip_only_no_resolve_block_falls_through_without_sniffing_or_dns() {
    let legacy = ClientProxySelector::with_options(vec![block_rule(vec!["10.0.0.0/8"])], true);
    assert!(!legacy.should_sniff(&prepared(&legacy, "192.0.2.1:443")));
    let selector = no_resolve(private());
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    allowed(
        &selector,
        &resolver,
        NetLocation::from_str(NAME, None).unwrap(),
    )
    .await;
    blocked(
        &selector,
        &resolver,
        NetLocation::from_str("10.0.0.1:443", None).unwrap(),
    )
    .await;
}
