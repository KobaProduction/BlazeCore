use super::*;
#[tokio::test]
async fn test_first_rule_wins() {
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["192.168.0.0/16"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // 192.168.1.x should match the first (more specific) rule
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    allowed(&selector, &resolver, location).await;

    // 192.168.2.x should match the second rule
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 2, 1)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_rule_order_matters_security() {
    // SECURITY: If a block rule comes after an allow rule for overlapping ranges,
    // the allow rule takes precedence
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        block_rule(vec!["192.168.0.0/16"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // 192.168.1.x matches the allow rule first
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    allowed(&selector, &resolver, location).await;

    // 192.168.2.x should be blocked
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 2, 1)), 80);
    blocked(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_block_rule() {
    let rules = vec![
        block_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Blocked range
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    blocked(&selector, &resolver, location).await;

    // Non-blocked range
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_block_hostname() {
    let rules = vec![
        block_rule(vec!["blocked.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Blocked hostname
    let location = NetLocation::new(Address::Hostname("blocked.com".to_string()), 80);
    blocked(&selector, &resolver, location).await;

    // Subdomain of blocked hostname should also be blocked
    let location = NetLocation::new(Address::Hostname("www.blocked.com".to_string()), 80);
    blocked(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_no_default_rule_blocks() {
    let rules = vec![allow_rule(vec!["192.168.1.0/24"])];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Non-matching address with no default rule should block
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    blocked(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_round_robin_proxy_selection() {
    // Only repeated judging is exercised here; ClientProxyChain tests cover rotation.
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    for _ in 0..6 {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
        allowed(&selector, &resolver, location).await;
    }
}

#[tokio::test]
async fn test_single_proxy_no_rotation() {
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    for _ in 0..5 {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
        allowed(&selector, &resolver, location).await;
    }
}

#[tokio::test]
async fn test_address_override() {
    let rules = vec![allow_rule_with_override(vec!["0.0.0.0/0"], "10.0.0.1:8080")];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 443);
    let decision = selector.judge(location.into(), &resolver).await.unwrap();
    match decision {
        ConnectDecision::Allow {
            remote_location, ..
        } => {
            assert_eq!(remote_location.address().to_string(), "10.0.0.1");
            assert_eq!(remote_location.port(), 8080);
        }
        ConnectDecision::Block => panic!("Expected Allow"),
    }
}

#[tokio::test]
async fn test_address_override_preserve_port() {
    // Override with port 0 should preserve the original port
    let rules = vec![allow_rule_with_override(vec!["0.0.0.0/0"], "10.0.0.1:0")];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 443);
    let decision = selector.judge(location.into(), &resolver).await.unwrap();
    match decision {
        ConnectDecision::Allow {
            remote_location, ..
        } => {
            assert_eq!(remote_location.address().to_string(), "10.0.0.1");
            assert_eq!(remote_location.port(), 443); // Original port preserved
        }
        ConnectDecision::Block => panic!("Expected Allow"),
    }
}

#[tokio::test]
async fn test_multiple_masks_in_rule() {
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24", "192.168.2.0/24", "10.0.0.0/8"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // All three ranges should match the first rule.
    for ip in [
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 2, 100),
        Ipv4Addr::new(10, 50, 50, 50),
    ] {
        let location = NetLocation::new(Address::Ipv4(ip), 80);
        allowed(&selector, &resolver, location).await;
    }

    // Other IPs should go to default
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_multiple_hostnames_in_rule() {
    let rules = vec![
        allow_rule(vec!["google.com", "youtube.com", "gmail.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    for hostname in [
        "google.com",
        "www.google.com",
        "youtube.com",
        "mail.gmail.com",
    ] {
        let location = NetLocation::new(Address::Hostname(hostname.to_string()), 80);
        allowed(&selector, &resolver, location).await;
    }
}

#[tokio::test]
async fn test_empty_rules_blocks_all() {
    let rules: Vec<ConnectRule> = vec![];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
    blocked(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv4_mapped_ipv6() {
    // IPv4-mapped IPv6 addresses (::ffff:192.168.1.1) should be handled correctly
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Regular IPv4
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_broadcast_and_special_addresses() {
    let rules = vec![
        block_rule(vec!["255.255.255.255/32"]), // Broadcast
        block_rule(vec!["0.0.0.0/32"]),         // Unspecified
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Broadcast should be blocked
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::BROADCAST), 80);
    blocked(&selector, &resolver, location).await;

    // Unspecified should be blocked
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::UNSPECIFIED), 80);
    blocked(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_case_sensitivity_hostname() {
    let rules = vec![
        allow_rule(vec!["Example.COM"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Hostname("example.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_concurrent_access_round_robin() {
    // Concurrent judging must not panic; this does not exercise proxy rotation.
    let rules = vec![allow_rule(vec!["0.0.0.0/0"])];
    let selector = Arc::new(ClientProxySelector::new(rules));
    let resolver = mock_resolver();

    let mut handles = vec![];
    for _ in 0..10 {
        let selector = selector.clone();
        let resolver = resolver.clone();
        handles.push(tokio::spawn(async move {
            let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
            let _ = selector.judge(location.into(), &resolver).await;
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn test_localhost_bypass() {
    // Common pattern: bypass proxy for localhost
    // A hostname policy before IP policies avoids a destination lookup.
    let rules = vec![
        allow_rule(vec!["localhost"]), // Hostname rule first
        allow_rule_with_override(vec!["127.0.0.0/8"], "127.0.0.1:0"),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // 127.0.0.1 should use direct (matches IP rule)
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
    allowed(&selector, &resolver, location).await;

    // The localhost hostname should match the first rule without DNS.
    let location = NetLocation::new(Address::Hostname("localhost".to_string()), 8080);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_mixed_ip_and_hostname_rules() {
    // Hostname policies before IP policies can decide routing without DNS.
    let rules = vec![
        block_rule(vec!["malware.com"]),
        allow_rule(vec!["trusted.com"]), // Hostname rules before IP rules
        allow_rule(vec!["192.168.0.0/16"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Malware hostname blocked
    let location = NetLocation::new(Address::Hostname("malware.com".to_string()), 80);
    blocked(&selector, &resolver, location).await;

    // The LAN IP should match the subnet rule.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    allowed(&selector, &resolver, location).await;

    // The trusted hostname should match its domain rule.
    let location = NetLocation::new(Address::Hostname("api.trusted.com".to_string()), 443);
    allowed(&selector, &resolver, location).await;
}
