use super::*;
#[tokio::test]
async fn test_selector_cache_disabled_for_few_rules() {
    // With few rules, cache should be disabled by default.
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    assert!(!selector.is_cache_enabled());

    // Routing should still work correctly
    let resolver = mock_resolver();
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100)), 80);
    let decision = selector.judge(location.into(), &resolver).await.unwrap();
    match decision {
        ConnectDecision::Allow { .. } => {}
        ConnectDecision::Block => panic!("Expected Allow"),
    }
}

#[tokio::test]
async fn test_selector_cache_enabled_explicitly() {
    // Force caching even with few rules.
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::with_options(rules, true);
    assert!(selector.is_cache_enabled());
}

#[tokio::test]
async fn test_selector_cache_enabled_with_many_rules() {
    // With many rules (>16), cache should be enabled even without DNS resolution
    let mut rules: Vec<ConnectRule> = (0..20)
        .map(|i| allow_rule(vec![&format!("10.0.{}.0/24", i)]))
        .collect();
    rules.push(allow_rule(vec!["0.0.0.0/0"]));

    let selector = ClientProxySelector::new(rules);
    assert!(selector.is_cache_enabled());
}

#[tokio::test]
async fn test_selector_cache_hit() {
    // Use selector_with_cache to ensure caching is enabled for this test
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100)), 80);

    // First call - cache miss
    assert_eq!(selector.cache_size(), 0);
    for _ in 0..2 {
        allowed(&selector, &resolver, location.clone()).await;
        assert_eq!(selector.cache_size(), 1);
    }
}
#[tokio::test]
async fn test_selector_cache_block_decision() {
    let rules = vec![
        block_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100)), 80);

    // First call - cache miss, should block
    let decision = selector
        .judge(location.clone().into(), &resolver)
        .await
        .unwrap();
    assert!(matches!(decision, ConnectDecision::Block));
    assert_eq!(selector.cache_size(), 1);

    // Second call - cache hit, still blocks
    let decision = selector.judge(location.into(), &resolver).await.unwrap();
    assert!(matches!(decision, ConnectDecision::Block));
}

#[tokio::test]
async fn test_selector_clear_cache() {
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();

    // Make some cached entries
    for i in 0..5 {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(10, 0, 0, i)), 80);
        let _ = selector.judge(location.into(), &resolver).await.unwrap();
    }
    assert_eq!(selector.cache_size(), 5);

    // Clear cache
    selector.clear_cache();
    assert_eq!(selector.cache_size(), 0);
}

#[tokio::test]
async fn test_selector_judge_uncached() {
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);

    let IngressTarget::Forward(target) = selector.prepare(location.into()).unwrap() else {
        panic!("expected a forwarding target");
    };
    let uncached = CachePolicy::new(0, 0, false, Default::default());
    let decision = selector
        .route_target(target, None, &resolver, uncached)
        .await
        .unwrap()
        .decision;
    assert!(matches!(decision, ConnectDecision::Allow { .. }));
    // Cache should still be empty
    assert_eq!(selector.cache_size(), 0);
}

#[tokio::test]
async fn test_selector_cache_different_destinations() {
    let rules = vec![
        allow_rule(vec!["192.168.0.0/16"]),
        allow_rule(vec!["10.0.0.0/8"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();

    // Hit different rules
    let loc_lan = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    let loc_private = NetLocation::new(Address::Ipv4(Ipv4Addr::new(10, 0, 0, 1)), 80);
    let loc_public = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    for location in [loc_lan.clone(), loc_private, loc_public] {
        allowed(&selector, &resolver, location).await;
    }
    assert_eq!(selector.cache_size(), 3);
    allowed(&selector, &resolver, loc_lan).await;
}
#[tokio::test]
async fn test_selector_cache_hostname_destinations() {
    let rules = vec![
        allow_rule(vec!["google.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();
    for name in ["www.google.com", "WWW.GOOGLE.COM"] {
        let location = NetLocation::new(Address::Hostname(name.into()), 443);
        allowed(&selector, &resolver, location).await;
        assert_eq!(selector.cache_size(), 1);
    }
}
#[tokio::test]
async fn test_selector_cache_with_custom_size() {
    // Force caching with a custom capacity.
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = ClientProxySelector::with_options_and_cache_size(rules, true, 5);
    let resolver = mock_resolver();
    let host = |i| NetLocation::new(Address::Ipv4(Ipv4Addr::new(10, 0, 0, i)), 80);
    for i in 0..5 {
        allowed(&selector, &resolver, host(i)).await;
    }
    assert_eq!(selector.cache_size(), 5);
    for (evicted, i) in [100, 200].into_iter().enumerate() {
        allowed(&selector, &resolver, host(i)).await;
        assert_eq!(selector.cache_size(), 5);
        assert!(
            selector
                .cache
                .as_ref()
                .unwrap()
                .get(&host(evicted as u8))
                .is_none()
        );
    }
}
#[tokio::test]
async fn test_selector_concurrent_cache_access() {
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = Arc::new(selector_with_cache(rules));
    let resolver = mock_resolver();

    let handles: Vec<_> = (0..10)
        .map(|i| tokio::spawn(cache_subnet(selector.clone(), resolver.clone(), i)))
        .collect();
    for handle in handles {
        handle.await.unwrap();
    }
    assert!(selector.cache_size() > 0);
}
async fn cache_subnet(selector: Arc<ClientProxySelector>, resolver: Arc<dyn Resolver>, i: u8) {
    for j in 0..100 {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(10, 0, i, j)), 80);
        allowed(&selector, &resolver, location).await;
    }
}
#[tokio::test]
async fn test_selector_cache_preserves_rule_priority() {
    // Ensure caching doesn't break rule priority
    let rules = vec![
        allow_rule(vec!["192.168.1.100/32"]), // Rule 0
        allow_rule(vec!["192.168.1.0/24"]),   // Rule 1
        allow_rule(vec!["192.168.0.0/16"]),   // Rule 2
        allow_rule(vec!["0.0.0.0/0"]),        // Rule 3
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();
    let cache = selector.cache.as_ref().unwrap();
    for (last, rule) in [(100, 0), (100, 0), (50, 1)] {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, last)), 80);
        allowed(&selector, &resolver, location.clone()).await;
        assert_eq!(cache.get(&location), Some(RuleKey::Match(rule)));
    }
}
