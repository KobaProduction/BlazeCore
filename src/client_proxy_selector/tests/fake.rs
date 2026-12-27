use super::*;

#[tokio::test]
async fn prepared_fake_names_survive_recycling_with_and_without_sni() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let context = small_context(&resolver);
    let selector = recycling(context.clone());
    let first = context.allocate("first.example", false).unwrap();
    let wire = format!("{first}:443");
    let frozen = prepared(&selector, &wire);
    let frozen_with_sni = prepared(&selector, &wire);
    let frozen_unmatched = prepared(&selector, &wire);
    assert!(frozen.is_fake_dns());
    assert!(selector.should_sniff(&frozen));
    context.allocate("second.example", false).unwrap();
    evicted(&selector, &resolver, &wire, frozen_unmatched).await;
    check_frozen(&selector, &resolver, &wire, [frozen, frozen_with_sni]).await;
    recycle(&context, first);
    check_recycled(&selector, &resolver, &wire).await;
}
async fn check_frozen(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    wire: &str,
    [frozen, frozen_with_sni]: [PreparedDestination; 2],
) {
    for (target, name) in [(frozen, None), (frozen_with_sni, Some("third.example"))] {
        let routed = selector
            .judge_prepared(target, name, resolver)
            .await
            .unwrap();
        assert_eq!(routed.wire_destination.to_string(), wire);
        assert_name(routed.decision, "first.example:443");
    }
}
fn small_context(resolver: &Arc<dyn Resolver>) -> Arc<DnsContext> {
    use crate::dns::fake_ip::FakeIpOptions;
    Arc::new(
        DnsContext::new(
            FakeIpOptions {
                ipv4_range: Some("198.18.0.0/29".into()),
                max_entries: 1,
                ..Default::default()
            },
            resolver.clone(),
        )
        .unwrap(),
    )
}
fn recycling(context: Arc<DnsContext>) -> ClientProxySelector {
    ClientProxySelector::new(vec![
        allow_rule(vec!["first.example"]),
        allow_rule(vec!["third.example"]),
    ])
    .with_sniff(true)
    .with_fake_dns_context(Some(context))
    .unwrap()
}
async fn evicted(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    wire: &str,
    frozen_unmatched: PreparedDestination,
) {
    let error = selector
        .prepare(NetLocation::from_str(wire, None).unwrap().into())
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(matches!(
        selector
            .judge_prepared(frozen_unmatched, Some("unmatched.example"), resolver)
            .await
            .unwrap()
            .decision,
        ConnectDecision::Block
    ));
}
fn assert_name(decision: ConnectDecision<'_>, name: &str) {
    let location = remote(decision);
    assert_eq!(location.location().to_string(), name);
    assert_eq!(location.resolved_addr(), None);
}
fn recycle(context: &DnsContext, first: IpAddr) {
    for index in 0..3 {
        context
            .allocate(&format!("unused{index}.example"), false)
            .unwrap();
    }
    assert_eq!(context.allocate("third.example", false).unwrap(), first);
}
async fn check_recycled(selector: &ClientProxySelector, resolver: &Arc<dyn Resolver>, wire: &str) {
    assert!(matches!(
        selector
            .judge_prepared(prepared(selector, wire), None, resolver)
            .await
            .unwrap()
            .decision,
        ConnectDecision::Allow { .. }
    ));
}
#[tokio::test]
async fn fake_dns_sni_bypasses_cached_hostname_rules_without_resolving() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let context = dual_stack(&resolver);
    let selector = cached(context.clone());
    for ipv6 in [false, true] {
        let ip = context.allocate("restored.example", ipv6).unwrap();
        for address in [
            crate::address::parse_address(&ip.to_string()).unwrap(),
            Address::Hostname(ip.to_string()),
        ] {
            check_sni(&selector, &resolver, NetLocation::new(address, 443)).await;
        }
    }
}
fn dual_stack(resolver: &Arc<dyn Resolver>) -> Arc<DnsContext> {
    Arc::new(
        DnsContext::new(
            crate::dns::fake_ip::FakeIpOptions {
                ipv6_range: Some("2001:2::/48".into()),
                ..Default::default()
            },
            resolver.clone(),
        )
        .unwrap(),
    )
}
fn cached(context: Arc<DnsContext>) -> ClientProxySelector {
    let mut rules = vec![
        block_rule(vec!["restored.example"]),
        allow_rule(vec!["sniff.example"]),
    ];
    rules.extend((0..17).map(|_| block_rule(vec!["irrelevant.example"])));
    ClientProxySelector::new(rules)
        .with_sniff(true)
        .with_fake_dns_context(Some(context))
        .unwrap()
}
async fn check_sni(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    wire: NetLocation,
) {
    blocked(selector, resolver, wire.clone()).await;
    let cache_len = selector.cache_size();
    let target = forward(selector, &wire);
    assert!(selector.should_sniff(&target));
    let routed = selector
        .judge_prepared(target, Some("sniff.example"), resolver)
        .await
        .unwrap();
    assert_eq!(routed.wire_destination, wire);
    assert_name(routed.decision, "restored.example:443");
    assert_eq!(selector.cache_size(), cache_len);
    blocked(selector, resolver, wire).await;
}

#[tokio::test]
async fn fake_dns_sni_ip_rules_resolve_only_the_restored_target_in_rule_order() {
    for ip_first in [false, true] {
        for resolved in ["192.0.2.1:443", "127.0.0.1:443"] {
            ordered(ip_first, resolved).await;
        }
    }
}
fn restored(ip_first: bool, resolved: &str) -> Arc<dyn Resolver> {
    if !ip_first {
        return Arc::new(NoDns);
    }
    let mut resolver = MockResolver::default();
    resolver.mappings.insert(
        "restored.example:443".into(),
        vec![resolved.parse().unwrap()],
    );
    Arc::new(resolver)
}
fn ordered_selector(context: &Arc<DnsContext>, ip_first: bool) -> ClientProxySelector {
    let mut rules = vec![
        block_rule(vec!["127.0.0.0/8"]),
        allow_rule(vec!["sniff.example"]),
    ];
    if !ip_first {
        rules.swap(0, 1);
    }
    ClientProxySelector::new(rules)
        .with_sniff(true)
        .with_fake_dns_context(Some(context.clone()))
        .unwrap()
}
async fn ordered(ip_first: bool, resolved: &str) {
    let resolver = restored(ip_first, resolved);
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let selector = ordered_selector(&context, ip_first);
    let ip = context.allocate("restored.example", false).unwrap();
    let input = prepared(&selector, &format!("{ip}:443"));
    let routed = selector
        .judge_prepared(input, Some("sniff.example"), &resolver)
        .await
        .unwrap();
    let address: SocketAddr = resolved.parse().unwrap();
    if ip_first && address.ip().is_loopback() {
        assert!(matches!(routed.decision, ConnectDecision::Block));
    } else {
        let location = remote(routed.decision);
        assert_eq!(location.location().to_string(), "restored.example:443");
        assert_eq!(location.resolved_addr(), ip_first.then_some(address));
    }
}
