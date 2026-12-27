use super::*;
use crate::dns::DnsRoute;
use crate::resolver::{DnsExchangeFuture, ResolveFuture};
use crate::rules::{Expression, Network};
use ::hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct ObservedDns {
    expected: DnsRoute,
    queries: Arc<AtomicUsize>,
}

impl Resolver for ObservedDns {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("precheck must not resolve the target")
    }

    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        assert_ne!(self.expected, DnsRoute::Block, "blocked name reached DNS");
        assert_eq!(route, self.expected);
        Some(Arc::new(SelectedDns(self.queries.clone())))
    }

    fn exchange(&self, _: Vec<u8>) -> DnsExchangeFuture {
        panic!("unexpected fallback to common DNS")
    }
}

#[derive(Debug)]
struct SelectedDns(Arc<AtomicUsize>);

impl Resolver for SelectedDns {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("unexpected second lookup")
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(Message::from_vec(&bytes)
                .unwrap()
                .into_response()
                .to_vec()
                .unwrap())
        })
    }
}

fn intercepted(rules: Vec<ConnectRule>, dns: Arc<dyn Resolver>) -> Arc<DnsContext> {
    let selector = ClientProxySelector::new(rules).with_dns_interception(dns, true);
    let wire = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let IngressTarget::LocalDns { context, .. } = selector.prepare(wire.into()).unwrap() else {
        panic!("expected local interception")
    };
    context
}

async fn check(rules: Vec<ConnectRule>, name: &str, expected: DnsRoute) {
    let queries = Arc::new(AtomicUsize::new(0));
    let dns = ObservedDns {
        expected,
        queries: queries.clone(),
    };
    let context = intercepted(rules, Arc::new(dns));
    let (code, count) = match expected {
        DnsRoute::Block => (ResponseCode::Refused, 0),
        _ => (ResponseCode::NoError, 4),
    };
    for tcp in [false, true] {
        for kind in [RecordType::A, RecordType::AAAA] {
            let mut query = Message::query();
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
            assert_eq!(reply(&context, query, tcp).await, code);
        }
    }
    assert_eq!(queries.load(Ordering::SeqCst), count);
}

async fn reply(context: &DnsContext, query: Message, tcp: bool) -> ResponseCode {
    let bytes = context
        .exchange(query.to_vec().unwrap(), tcp)
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&bytes).unwrap().metadata.response_code
}

fn reject(networks: Vec<Network>) -> ConnectRule {
    let expression = Expression::All(vec![
        Expression::Domain(vec!["private.example".into()]),
        Expression::Network(networks),
    ]);
    let predicate = Compiler::default().compile(expression).unwrap();
    ConnectRule::compiled(predicate, false, ConnectAction::Block)
}

fn direct_default(strategy: DomainStrategy) -> ConnectRule {
    let mut rule = allow_rule(vec!["0.0.0.0/0"]);
    rule.policy_default = Some(strategy);
    rule
}

#[tokio::test]
async fn all_transports_block_without_any_external_query() {
    use Network::{Tcp, Udp};
    for mut rules in [
        vec![reject(vec![Tcp, Udp])],
        vec![reject(vec![Tcp]), reject(vec![Udp])],
    ] {
        rules.push(direct_default(DomainStrategy::AsIs));
        check(rules, "private.example.", DnsRoute::Block).await;
    }
}

#[tokio::test]
async fn non_host_queries_cannot_escape_a_reject_policy() {
    for name in ["*.blocked.example.", "."] {
        let mut fallback = block_rule(vec!["0.0.0.0/0"]);
        fallback.policy_default = Some(DomainStrategy::AsIs);
        check(vec![fallback], name, DnsRoute::Block).await;
    }
}

fn proxy_no_resolve() -> ConnectRule {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let rule = crate::config::test_support::from_json(serde_json::json!({
        "masks":"192.0.2.0/24",
        "client_proxy":{"address":"127.0.0.1:1080","protocol":{"type":"socks"}}
    }))
    .unwrap();
    let mut selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
        vec![rule],
        mock_resolver(),
        &resources,
    )
    .unwrap();
    let mut rule = selector.rules.pop().unwrap();
    rule.no_resolve = true;
    rule
}

#[tokio::test]
async fn cached_ip_can_activate_a_later_no_resolve_proxy_rule() {
    for strategy in [DomainStrategy::IpOnDemand, DomainStrategy::IpIfNonMatch] {
        let rules = vec![
            allow_rule(vec!["10.0.0.0/8"]),
            proxy_no_resolve(),
            direct_default(strategy),
        ];
        check(rules, "private.example.", DnsRoute::Unknown).await;
        let rules = vec![
            proxy_no_resolve(),
            allow_rule(vec!["10.0.0.0/8"]),
            direct_default(strategy),
        ];
        check(rules, "private.example.", DnsRoute::Direct).await;
    }
}

fn partial_rules(strategy: DomainStrategy, name: &str) -> Vec<ConnectRule> {
    let expression = Expression::Any(vec![
        Expression::DestinationPort(vec![443]),
        Expression::All(vec![
            Expression::Domain(vec![name.into()]),
            Expression::IpCidr(vec!["10.0.0.0/8".into()]),
        ]),
    ]);
    let predicate = Compiler::default().compile(expression).unwrap();
    let first = ConnectRule::compiled(predicate, false, ConnectAction::Block);
    let mut later = allow_rule(vec!["192.0.2.0/24"]);
    later.no_resolve = true;
    let mut fallback = block_rule(vec!["0.0.0.0/0"]);
    fallback.policy_default = Some(strategy);
    vec![first, later, fallback]
}

#[tokio::test]
async fn only_reachable_ip_branches_can_enable_no_resolve() {
    for strategy in [DomainStrategy::IpOnDemand, DomainStrategy::IpIfNonMatch] {
        let rules = partial_rules(strategy, "other.example");
        check(rules, "private.example.", DnsRoute::Block).await;
        let rules = partial_rules(strategy, "private.example");
        check(rules, "private.example.", DnsRoute::Unknown).await;
    }
}

#[tokio::test]
async fn explicit_first_pass_rule_wins_over_deferred_candidates() {
    let rules = vec![
        allow_rule(vec!["10.0.0.0/8"]),
        proxy_no_resolve(),
        block_rule(vec!["private.example"]),
        direct_default(DomainStrategy::IpIfNonMatch),
    ];
    check(rules, "private.example.", DnsRoute::Block).await;
}
