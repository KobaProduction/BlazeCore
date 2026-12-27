use super::*;
#[tokio::test]
async fn catch_all_rejects_invalid_supplied_names_but_ignores_bad_hints() {
    let selector = ClientProxySelector::new(vec![allow_rule(vec!["0.0.0.0/0"])]);
    for name in ["", "example.com..", "a b", "é.example"] {
        assert!(
            selector
                .prepare(NetLocation::new(Address::Hostname(name.into()), 443).into())
                .is_err()
        );
    }
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let routed = selector
        .judge_prepared(
            prepared(&selector, "192.0.2.1:443"),
            Some("bad hint"),
            &resolver,
        )
        .await
        .unwrap();
    assert!(matches!(routed.decision, ConnectDecision::Allow { .. }));
}

#[tokio::test]
async fn sniff_preserves_real_ip_and_order_without_dns() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    for ip_first in [true, false] {
        let mut rules = vec![
            block_rule(vec!["127.0.0.0/8"]),
            allow_rule(vec!["allowed.example"]),
        ];
        if !ip_first {
            rules.swap(0, 1);
        }
        let selector = ClientProxySelector::new(rules).with_sniff(true);
        for destination in ["127.0.0.1:443", "203.0.113.7:443", "[2001:db8::7]:443"] {
            verify_order(&selector, &resolver, ip_first, destination).await;
        }
    }
}
async fn verify_order(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    ip_first: bool,
    destination: &str,
) {
    let target = prepared(selector, destination);
    assert!(selector.should_sniff(&target));
    let routed = selector
        .judge_prepared(target, Some("allowed.example"), resolver)
        .await
        .unwrap();
    assert_eq!(
        routed.wire_destination,
        NetLocation::from_str(destination, None).unwrap()
    );
    if ip_first && destination.starts_with("127.") {
        assert!(matches!(routed.decision, ConnectDecision::Block));
    } else {
        assert_eq!(remote(routed.decision).location(), &routed.wire_destination);
    }
}
#[tokio::test]
async fn sniff_bypasses_warmed_allow_and_block_caches() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let mut rules = vec![
        block_rule(vec!["blocked.example"]),
        allow_rule(vec!["allowed.example"]),
        block_rule(vec!["203.0.113.8"]),
    ];
    rules.extend((0..17).map(|_| block_rule(vec!["irrelevant.example"])));
    rules.push(allow_rule(vec!["0.0.0.0/0"]));
    let selector = ClientProxySelector::new(rules).with_sniff(true);
    for (destination, ordinary_allowed, name) in [
        ("203.0.113.7:443", true, "blocked.example"),
        ("203.0.113.8:443", false, "allowed.example"),
    ] {
        verify_cache(&selector, &resolver, destination, ordinary_allowed, name).await;
    }
}
async fn verify_cache(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    destination: &str,
    ordinary_allowed: bool,
    name: &str,
) {
    let location = NetLocation::from_str(destination, None).unwrap();
    ordinary(selector, resolver, location.clone(), ordinary_allowed).await;
    let cache_len = selector.cache_size();
    let decision = selector
        .judge_prepared(prepared(selector, destination), Some(name), resolver)
        .await
        .unwrap()
        .decision;
    assert_eq!(
        matches!(decision, ConnectDecision::Allow { .. }),
        !ordinary_allowed
    );
    assert_eq!(selector.cache_size(), cache_len);
    ordinary(selector, resolver, location, ordinary_allowed).await;
}
async fn ordinary(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    location: NetLocation,
    ordinary_allowed: bool,
) {
    assert_eq!(
        matches!(
            selector.judge(location.into(), resolver).await.unwrap(),
            ConnectDecision::Allow { .. }
        ),
        ordinary_allowed
    );
}
#[tokio::test]
async fn sniff_override_preserves_wire_identity_and_inherits_port() {
    let selector = ClientProxySelector::new(vec![allow_rule_with_override(
        vec!["allowed.example"],
        "192.0.2.9",
    )]);
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let routed = selector
        .judge_prepared(
            prepared(&selector, "203.0.113.7:8443"),
            Some("allowed.example"),
            &resolver,
        )
        .await
        .unwrap();
    assert_eq!(routed.wire_destination.to_string(), "203.0.113.7:8443");
    let remote_location = remote(routed.decision);
    assert_eq!(remote_location.location().to_string(), "192.0.2.9:8443");
}
#[tokio::test]
async fn supplied_hostnames_remain_ineligible_for_sniffing() {
    let selector =
        ClientProxySelector::new(vec![allow_rule(vec!["sniff.example"])]).with_sniff(true);
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let target = prepared(&selector, "supplied.example:443");
    assert!(!selector.should_sniff(&target));
    let error = selector
        .judge_prepared(target, Some("sniff.example"), &resolver)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}
