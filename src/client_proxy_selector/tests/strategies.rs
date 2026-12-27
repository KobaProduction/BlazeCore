use super::*;
use crate::dns::DnsRoute;
use crate::rules::Expression;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
struct Answers(AtomicUsize);

impl Resolver for Answers {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        assert_eq!(location, &destination());
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(vec![
                "192.0.2.1:443".parse().unwrap(),
                "[2001:db8::42]:443".parse().unwrap(),
            ])
        })
    }
}

#[derive(Debug)]
struct InterruptedDns;
impl Resolver for InterruptedDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Err(std::io::ErrorKind::Interrupted.into()) })
    }
}

#[derive(Debug)]
struct ProtectedDns(Arc<dyn Resolver>);
impl Resolver for ProtectedDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("private lookup escaped to the common resolver")
    }
    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        assert_eq!(route, DnsRoute::Unknown);
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct EmptyDns;
impl Resolver for EmptyDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Ok(Vec::new()) })
    }
}

async fn failed_lookup(resolver: Arc<dyn Resolver>, expected: std::io::ErrorKind) {
    for strategy in [DomainStrategy::IpIfNonMatch, DomainStrategy::IpOnDemand] {
        let block = block_rule(vec!["10.0.0.0/8"]);
        let mut direct = allow_rule(vec!["0.0.0.0/0"]);
        direct.policy_default = Some(strategy);
        let selector = ClientProxySelector::new(vec![block, direct]);
        let result = selector.judge(destination().into(), &resolver).await;
        assert_eq!(result.unwrap_err().kind(), expected);
    }
}

#[tokio::test]
async fn network_change_or_protected_failure_never_falls_through_to_direct() {
    use std::io::ErrorKind::{Interrupted, NotFound};
    failed_lookup(Arc::new(InterruptedDns), Interrupted).await;
    failed_lookup(Arc::new(ProtectedDns(mock_resolver())), NotFound).await;
    failed_lookup(Arc::new(ProtectedDns(Arc::new(EmptyDns))), NotFound).await;
}

fn destination() -> NetLocation {
    NetLocation::from_str("two.example:443", None).unwrap()
}

fn policy(strategy: DomainStrategy, mut rules: Vec<ConnectRule>) -> ClientProxySelector {
    let mut fallback = block_rule(vec!["0.0.0.0/0"]);
    fallback.policy_default = Some(strategy);
    rules.push(fallback);
    ClientProxySelector::new(rules)
}

async fn check(selector: ClientProxySelector, expected: bool, lookups: usize) {
    let dns = Arc::new(Answers::default());
    let resolver: Arc<dyn Resolver> = dns.clone();
    let result = selector
        .judge(destination().into(), &resolver)
        .await
        .unwrap();
    assert_eq!(dns.0.load(Ordering::SeqCst), lookups);
    assert_eq!(matches!(result, ConnectDecision::Allow { .. }), expected);
    if let ConnectDecision::Allow {
        remote_location, ..
    } = result
    {
        assert_eq!(remote_location.location(), &destination());
        assert_eq!(remote_location.resolved_addr(), None);
    }
}

fn ip_rules() -> Vec<ConnectRule> {
    vec![
        block_rule(vec!["10.0.0.0/8"]),
        allow_rule(vec!["2001:db8::/32"]),
    ]
}

#[tokio::test]
async fn fallback_waits_for_all_passes_and_ip_match_checks_every_answer() {
    use DomainStrategy::*;
    check(policy(AsIs, ip_rules()), false, 0).await;
    check(policy(IpIfNonMatch, ip_rules()), true, 1).await;
    check(policy(IpOnDemand, ip_rules()), true, 1).await;
}

#[tokio::test]
async fn explicit_catch_all_or_domain_block_stops_the_first_pass() {
    use DomainStrategy::*;
    for mask in ["0.0.0.0/0", "two.example"] {
        let rules = || {
            let mut rules = ip_rules();
            rules.push(block_rule(vec![mask]));
            rules
        };
        check(policy(AsIs, rules()), false, 0).await;
        check(policy(IpIfNonMatch, rules()), false, 0).await;
        check(policy(IpOnDemand, rules()), true, 1).await;
    }
}

#[derive(Debug)]
struct FailedCommon;
impl Resolver for FailedCommon {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Err(std::io::ErrorKind::NotFound.into()) })
    }
    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        if route == DnsRoute::Direct {
            return Some(Arc::new(Answers::default()));
        }
        None
    }
}

#[tokio::test]
async fn failed_common_lookup_never_admits_a_direct_ip_matching_a_prior_block() {
    let rules = vec![
        block_rule(vec!["192.0.2.0/24", "2001:db8::/32"]),
        allow_rule(vec!["two.example"]),
    ];
    let selector = policy(DomainStrategy::IpOnDemand, rules);
    let resolver: Arc<dyn Resolver> = Arc::new(FailedCommon);
    let error = selector
        .judge(destination().into(), &resolver)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn routing_dns_failure_can_reach_a_later_name_rule() {
    let mut rules = ip_rules();
    rules.push(allow_rule(vec!["two.example"]));
    let selector = policy(DomainStrategy::IpOnDemand, rules);
    let resolver: Arc<dyn Resolver> = Arc::new(FailedCommon);
    allowed(&selector, &resolver, destination()).await;
}

#[tokio::test]
async fn negate_applies_to_the_whole_answer_set() {
    let ip = Expression::IpCidr(vec!["2001:db8::/32".to_owned()]);
    let predicate = Compiler::default()
        .compile(Expression::Not(Box::new(ip)))
        .unwrap();
    let rules = vec![
        ConnectRule::compiled(predicate, false, ConnectAction::Block),
        allow_rule(vec!["two.example"]),
    ];
    check(policy(DomainStrategy::IpOnDemand, rules), true, 1).await;
}

fn dns(selector: &ClientProxySelector) -> DnsRoute {
    let rules: Vec<_> = selector
        .rules
        .iter()
        .map(dns_policy::DnsRule::from)
        .collect();
    dns_policy::dns_route(&rules, selector.strategy, "Two.Example.")
}

#[test]
fn dns_precheck_respects_domain_and_ip_order() {
    let rules = || {
        vec![
            block_rule(vec!["10.0.0.0/8"]),
            allow_rule(vec!["two.example"]),
        ]
    };
    assert_eq!(
        dns(&policy(DomainStrategy::AsIs, rules())),
        DnsRoute::Direct
    );
    assert_eq!(
        dns(&policy(DomainStrategy::IpOnDemand, rules())),
        DnsRoute::Unknown
    );
    assert_eq!(
        dns(&policy(DomainStrategy::IpIfNonMatch, ip_rules())),
        DnsRoute::Unknown
    );
    assert_eq!(dns(&policy(DomainStrategy::AsIs, vec![])), DnsRoute::Block);
}

#[test]
fn unknown_port_and_domain_block_agree_before_dns() {
    let expression =
        Expression::from_config(serde_json::json!({"destination_port":[443]})).unwrap();
    let mut port = block_rule(vec!["0.0.0.0/0"]);
    port.predicate = Compiler::default().compile(expression).unwrap();
    let domain = block_rule(vec!["two.example"]);
    let mut direct = allow_rule(vec!["0.0.0.0/0"]);
    direct.policy_default = Some(DomainStrategy::AsIs);
    let selector = ClientProxySelector::new(vec![port, domain, direct]);
    assert_eq!(dns(&selector), DnsRoute::Block);
}

#[test]
fn no_resolve_ip_cannot_hide_a_later_dns_block() {
    use DomainStrategy::*;
    let mut ranges = crate::rules::IpRanges::default();
    ranges.add_cidr("192.0.2.0/24").unwrap();
    let predicate = Compiler::default()
        .compile(Expression::Ranges(ranges, true))
        .unwrap();
    for strategy in [AsIs, IpIfNonMatch, IpOnDemand] {
        let mut rule = allow_rule(vec!["0.0.0.0/0"]);
        rule.predicate = predicate.clone();
        let rules = vec![rule, block_rule(vec!["two.example"])];
        assert_eq!(dns(&policy(strategy, rules)), DnsRoute::Block);
    }
}

#[test]
fn dns_precheck_does_not_assign_the_port_or_network_of_the_query() {
    for filter in [
        serde_json::json!({"not":{"network":"tcp"}}),
        serde_json::json!({"network":"udp"}),
        serde_json::json!({"destination_port":[443]}),
        serde_json::json!({"any":[{"ip_cidr":["10.0.0.0/8"]},{"destination_port":[443]}]}),
    ] {
        let expression = Expression::from_config(filter).unwrap();
        let mut rule = allow_rule(vec!["two.example"]);
        rule.predicate = Compiler::default().compile(expression).unwrap();
        let selector = policy(DomainStrategy::AsIs, vec![rule]);
        assert_eq!(dns(&selector), DnsRoute::Unknown);
    }
}
