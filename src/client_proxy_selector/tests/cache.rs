use super::*;
#[test]
fn test_routing_cache_key_from_location_hostname() {
    let location = NetLocation::new(Address::Hostname("Example.COM".to_string()), 443);
    let key = RoutingCacheKey::from_location(&location);
    match key {
        RoutingCacheKey::Hostname { hostname, port } => {
            assert_eq!(hostname, "example.com"); // Should be lowercased
            assert_eq!(port, 443);
        }
        _ => panic!("Expected Hostname key"),
    }
}

#[test]
fn test_routing_cache_key_from_location_ipv4() {
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    let key = RoutingCacheKey::from_location(&location);
    match key {
        RoutingCacheKey::Ipv4 { addr, port } => {
            assert_eq!(addr, Ipv4Addr::new(192, 168, 1, 1));
            assert_eq!(port, 80);
        }
        _ => panic!("Expected Ipv4 key"),
    }
}

#[test]
fn test_routing_cache_key_from_location_ipv6() {
    let location = NetLocation::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 8080);
    let key = RoutingCacheKey::from_location(&location);
    match key {
        RoutingCacheKey::Ipv6 { addr, port } => {
            assert_eq!(addr, Ipv6Addr::LOCALHOST);
            assert_eq!(port, 8080);
        }
        _ => panic!("Expected Ipv6 key"),
    }
}

#[test]
fn test_routing_cache_basic_operations() {
    let cache = RoutingCache::new(100);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);

    // Initially no entry
    assert!(cache.get(&location).is_none());

    // Insert and retrieve
    cache.insert(&location, RuleKey::Match(5));
    assert_eq!(cache.len(), 1);

    let cached = cache.get(&location);
    assert!(cached.is_some());
    match cached.unwrap() {
        RuleKey::Match(idx) => assert_eq!(idx, 5),
        RuleKey::NoMatch => panic!("Expected Allow"),
    }
}

#[test]
fn test_routing_cache_block_decision() {
    let cache = RoutingCache::new(100);
    let location = NetLocation::new(Address::Hostname("blocked.com".to_string()), 443);

    cache.insert(&location, RuleKey::NoMatch);

    let cached = cache.get(&location);
    assert!(matches!(cached, Some(RuleKey::NoMatch)));
}

#[test]
fn test_routing_cache_different_ports() {
    let cache = RoutingCache::new(100);
    let loc_80 = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
    let loc_443 = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 443);

    cache.insert(&loc_80, RuleKey::Match(1));
    cache.insert(&loc_443, RuleKey::Match(2));

    // Same IP, different ports should be different cache entries
    match cache.get(&loc_80).unwrap() {
        RuleKey::Match(idx) => assert_eq!(idx, 1),
        _ => panic!("Expected Allow(1)"),
    }
    match cache.get(&loc_443).unwrap() {
        RuleKey::Match(idx) => assert_eq!(idx, 2),
        _ => panic!("Expected Allow(2)"),
    }
}

#[test]
fn test_routing_cache_hostname_case_insensitive() {
    let cache = RoutingCache::new(100);

    // Insert with uppercase
    let loc_upper = NetLocation::new(Address::Hostname("EXAMPLE.COM".to_string()), 443);
    cache.insert(&loc_upper, RuleKey::Match(1));

    // Retrieve with lowercase - should find it
    let loc_lower = NetLocation::new(Address::Hostname("example.com".to_string()), 443);
    assert!(cache.get(&loc_lower).is_some());

    // Retrieve with mixed case - should find it
    let loc_mixed = NetLocation::new(Address::Hostname("Example.Com".to_string()), 443);
    assert!(cache.get(&loc_mixed).is_some());
}

#[test]
fn test_routing_cache_clear() {
    let cache = RoutingCache::new(100);

    // Add some entries
    for i in 0..10 {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, i)), 80);
        cache.insert(&location, RuleKey::Match(i as usize));
    }
    assert_eq!(cache.len(), 10);

    // Clear
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);

    // Verify entries are gone
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 0)), 80);
    assert!(cache.get(&location).is_none());
}

#[test]
fn test_routing_cache_lru_eviction() {
    // Small cache to test eviction
    let cache = RoutingCache::new(3);
    let [first, second, third, fourth] =
        [1, 2, 3, 4].map(|n| NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 0, 0, n)), 80));
    for (index, item) in [&first, &second, &third].into_iter().enumerate() {
        cache.insert(item, RuleKey::Match(index + 1));
    }
    assert_eq!(cache.len(), 3);
    cache.insert(&fourth, RuleKey::Match(4));
    assert_eq!(cache.len(), 3);
    assert!(cache.get(&first).is_none());
    for (index, item) in [&second, &third, &fourth].into_iter().enumerate() {
        assert_eq!(cache.get(item), Some(RuleKey::Match(index + 2)));
    }
}
#[test]
fn test_routing_cache_overwrite() {
    let cache = RoutingCache::new(100);
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);

    // Insert Allow
    cache.insert(&location, RuleKey::Match(1));
    match cache.get(&location).unwrap() {
        RuleKey::Match(idx) => assert_eq!(idx, 1),
        _ => panic!("Expected Allow(1)"),
    }

    // Overwrite with Block
    cache.insert(&location, RuleKey::NoMatch);
    assert!(matches!(cache.get(&location), Some(RuleKey::NoMatch)));

    // Overwrite with different Allow
    cache.insert(&location, RuleKey::Match(5));
    match cache.get(&location).unwrap() {
        RuleKey::Match(idx) => assert_eq!(idx, 5),
        _ => panic!("Expected Allow(5)"),
    }
}
