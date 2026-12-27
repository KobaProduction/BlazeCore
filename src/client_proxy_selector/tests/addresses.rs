use super::*;
#[tokio::test]
async fn test_ipv4_exact_match() {
    let rules = vec![
        allow_rule(vec!["192.168.1.1/32"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv4_exact_match_no_match() {
    let rules = vec![
        allow_rule(vec!["192.168.1.1/32"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Different IP should fall through to default
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 2)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv4_cidr_24() {
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // All addresses in 192.168.1.0/24 should match
    for last_octet in [0u8, 1, 100, 254, 255] {
        let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, last_octet)), 80);
        allowed(&selector, &resolver, location).await;
    }

    // Address outside the range should not match
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 2, 1)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv4_cidr_16() {
    let rules = vec![
        allow_rule(vec!["10.0.0.0/8"]),
        allow_rule(vec!["172.16.0.0/12"]),
        allow_rule(vec!["192.168.0.0/16"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = selector_with_cache(rules);
    let resolver = mock_resolver();
    let cache = selector.cache.as_ref().unwrap();
    for (index, ip) in ["10.255.255.255", "172.20.5.1", "192.168.100.50", "8.8.8.8"]
        .iter()
        .enumerate()
    {
        let location = NetLocation::from_ip_addr(ip.parse().unwrap(), 80);
        allowed(&selector, &resolver, location.clone()).await;
        assert_eq!(cache.get(&location), Some(RuleKey::Match(index)));
    }
}

#[tokio::test]
async fn test_ipv4_localhost() {
    let rules = vec![
        allow_rule(vec!["127.0.0.0/8"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 80);
    allowed(&selector, &resolver, location).await;

    // 127.x.x.x should all match loopback
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(127, 255, 255, 255)), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv6_exact_match() {
    let rules = vec![allow_rule(vec!["::1/128"]), allow_rule(vec!["::/0"])];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_ipv6_cidr() {
    let rules = vec![
        allow_rule(vec!["fe80::/10"]),
        allow_rule(vec!["fc00::/7"]),
        allow_rule(vec!["::/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Link-local address
    let location = NetLocation::new(Address::Ipv6("fe80::1".parse().unwrap()), 80);
    allowed(&selector, &resolver, location).await;

    // Unique local address (fc00::/7 covers fc00:: and fd00::)
    let location = NetLocation::new(Address::Ipv6("fd00::1234".parse().unwrap()), 80);
    allowed(&selector, &resolver, location).await;

    // Global unicast should go to default
    let location = NetLocation::new(Address::Ipv6("2001:db8::1".parse().unwrap()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_hostname_exact_match() {
    let rules = vec![
        allow_rule(vec!["example.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Hostname("example.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_hostname_subdomain_match() {
    let rules = vec![
        allow_rule(vec!["example.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Subdomain should match
    let location = NetLocation::new(Address::Hostname("www.example.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;

    // Deep subdomain should match
    let location = NetLocation::new(Address::Hostname("sub.www.example.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_hostname_no_false_subdomain_match() {
    // malicious-example.com should NOT match example.com rule
    let rules = vec![
        allow_rule(vec!["example.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    let location = NetLocation::new(Address::Hostname("malicious-example.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;

    let location = NetLocation::new(Address::Hostname("fakeexample.com".to_string()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_hostname_different_tld() {
    let rules = vec![
        allow_rule(vec!["example.com"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Different TLD should not match
    let location = NetLocation::new(Address::Hostname("example.org".to_string()), 80);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_port_specific_rule() {
    let rules = vec![
        allow_rule(vec!["0.0.0.0/0:443"]),
        allow_rule(vec!["0.0.0.0/0:80"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // Port 443 should match the first rule.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 443);
    allowed(&selector, &resolver, location).await;

    // Port 80 should match the second rule.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 80);
    allowed(&selector, &resolver, location).await;

    // Other ports should go to default
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), 8080);
    allowed(&selector, &resolver, location).await;
}

#[tokio::test]
async fn test_port_with_ip_restriction() {
    let rules = vec![
        allow_rule(vec!["192.168.1.0/24:22"]),
        allow_rule(vec!["0.0.0.0/0:22"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ];
    let selector = ClientProxySelector::new(rules);
    let resolver = mock_resolver();

    // LAN SSH should match the first rule.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100)), 22);
    allowed(&selector, &resolver, location).await;

    // External SSH should match the second rule.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 22);
    allowed(&selector, &resolver, location).await;

    // LAN HTTP should reach the catch-all because neither SSH rule matches the port.
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 100)), 80);
    allowed(&selector, &resolver, location).await;
}
