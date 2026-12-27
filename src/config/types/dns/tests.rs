use super::*;

#[test]
fn native_cache_defaults_and_explicit_values_round_trip() {
    for (input, expected) in [
        (r#""system""#, None),
        (r#"{"url":"system"}"#, None),
        (r#"{"url":"system","native_cache_secs":0}"#, Some(0)),
        (r#"{"url":"system","native_cache_secs":7}"#, Some(7)),
        (
            r#"{"url":"system","native_cache_secs":4294967295}"#,
            Some(u32::MAX),
        ),
    ] {
        let spec: DnsServerSpec = serde_json::from_str(input).unwrap();
        assert_eq!(spec.native_cache_secs(), expected);
        let value = serde_json::to_value(&spec).unwrap();
        let restored: DnsServerSpec = serde_json::from_value(value).unwrap();
        assert_eq!(restored.native_cache_secs(), expected);
        let json = serde_json::to_string(&spec).unwrap();
        let decoded: DnsServerSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.native_cache_secs(), expected);
    }
}

#[test]
fn native_cache_rejects_invalid_values_and_unknown_fields() {
    for value in [
        "-1",
        "1.5",
        "4294967296",
        "null",
        "true",
        "[]",
        "{}",
        r#""60""#,
    ] {
        let yaml = format!(r#"{{"url":"system","native_cache_secs":{value}}}"#);
        assert!(
            serde_json::from_str::<DnsServerSpec>(&yaml).is_err(),
            "accepted {yaml}"
        );
    }
    reject_unknown_cache_fields();
}
fn reject_unknown_cache_fields() {
    for yaml in [
        r#"{"url":"system","native_cache_sec":0}"#,
        r#"{"url":"system","native_cache_secs":0,"extra":true}"#,
        r#"{"url":"udp://192.0.2.1","extra":true}"#,
    ] {
        assert!(
            serde_json::from_str::<DnsServerSpec>(yaml).is_err(),
            "accepted {yaml}"
        );
    }
    assert!(
        serde_json::from_str::<DnsConfig>(r#"{"servers":"system","native_cache_secs":0}"#).is_err()
    );
}

#[test]
fn test_dns_server_spec_simple() {
    let yaml = r#""system""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert!(matches!(spec, DnsServerSpec::Simple(ref s) if s == "system"));
    assert_eq!(spec.url(), "system");
    assert!(spec.client_chains().is_empty());
}

#[test]
fn test_dns_server_spec_url() {
    let yaml = r#""udp://8.8.8.8""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.url(), "udp://8.8.8.8");
}

#[test]
fn test_dns_server_spec_with_chain() {
    let yaml = r#"{"url":"https://1.1.1.1/dns-query","client_chain":"my-proxy"}"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.url(), "https://1.1.1.1/dns-query");
    assert!(!spec.client_chains().is_empty());
    assert!(spec.bootstrap_url().is_none());
    assert!(spec.server_name().is_none());
}

#[test]
fn test_dns_server_spec_with_bootstrap() {
    let yaml =
        r#"{"url":"tls://dns.google","bootstrap_url":"udp://8.8.8.8","server_name":"dns.google"}"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.url(), "tls://dns.google");
    assert!(spec.client_chains().is_empty());
    assert_eq!(spec.bootstrap_url(), Some("udp://8.8.8.8"));
    assert_eq!(spec.server_name(), Some("dns.google"));
}

#[test]
fn test_dns_server_spec_with_bootstrap_group_ref() {
    let yaml = r#"{"url":"https://cloudflare-dns.com/dns-query","client_chain":"privacy-proxy","bootstrap_url":"fast-dns"}"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.url(), "https://cloudflare-dns.com/dns-query");
    assert!(!spec.client_chains().is_empty());
    assert_eq!(spec.bootstrap_url(), Some("fast-dns"));
}

#[test]
fn test_dns_config_group() {
    let yaml = r#"
{
  "dns_group": "my-dns",
  "dns_servers": [
    "system",
    "udp://8.8.8.8",
    {
      "url": "https://1.1.1.1/dns-query",
      "client_chain": "proxy-group"
    }
  ]
}
"#;
    let group: DnsConfigGroup = serde_json::from_str(yaml).unwrap();
    assert_eq!(group.dns_group, "my-dns");
    let servers = group.dns_servers.into_vec();
    assert_eq!(servers.len(), 3);
}

#[test]
fn test_dns_config_bare_group_name_rejected() {
    // Bare group names are not allowed - must use servers field
    let yaml = r#""my-dns-group""#;
    let result: Result<DnsConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_err(), "bare group name should be rejected");
}

#[test]
fn test_dns_config_with_servers() {
    let yaml = r#"{"servers":["system","udp://8.8.8.8"]}"#;
    let config: DnsConfig = serde_json::from_str(yaml).unwrap();
    let servers = config.servers.into_vec();
    assert_eq!(servers.len(), 2);
}

#[test]
fn test_dns_config_with_servers_group_ref() {
    // Group reference inside servers field is allowed
    let yaml = r#"{"servers":"my-dns-group"}"#;
    let config: DnsConfig = serde_json::from_str(yaml).unwrap();
    let servers = config.servers.into_vec();
    assert_eq!(servers.len(), 1);
    assert!(servers[0].as_group_ref().is_some());
    assert_eq!(servers[0].as_group_ref(), Some("my-dns-group"));
}

#[test]
fn test_dns_config_resolved_group() {
    // After validation, servers should be a single group name
    let config = DnsConfig {
        policy: Default::default(),
        hosts: Default::default(),
        fake_ip: None,
        servers: NoneOrSome::One(DnsServerSpec::Simple("my-resolved-group".to_string())),
    };
    assert_eq!(config.resolved_group(), Some("my-resolved-group"));
}

#[test]
fn test_dns_server_spec_group_ref() {
    // Group reference (no URL scheme)
    let yaml = r#""base-dns""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert!(spec.as_group_ref().is_some());
    assert_eq!(spec.as_group_ref(), Some("base-dns"));
}

#[test]
fn test_dns_server_spec_url_not_group_ref() {
    // URLs should not be detected as group refs
    for url in [
        "system",
        "udp://8.8.8.8",
        "tcp://1.1.1.1",
        "tls://dns.google",
        "https://cloudflare.com/dns-query",
        "h3://cloudflare.com/dns-query",
    ] {
        let spec = DnsServerSpec::Simple(url.to_string());
        assert!(
            !spec.as_group_ref().is_some(),
            "{} should not be a group ref",
            url
        );
        assert!(spec.as_group_ref().is_none());
    }
}

#[test]
fn test_dns_server_spec_with_options_not_group_ref() {
    // WithOptions is never a group ref
    let spec = DnsServerSpec::WithOptions {
        domains: Vec::new(),
        skip_fallback: false,
        final_query: false,
        url: "tls://dns.google".to_string(),
        client_chain: NoneOrSome::None,
        bootstrap_url: None,
        server_name: None,
        ip_strategy: IpStrategy::default(),
        timeout_secs: default_timeout_secs(),
        connect_timeout_secs: default_connect_timeout_secs(),
        attempts: default_attempts(),
        native_cache_secs: None,
    };
    assert!(!spec.as_group_ref().is_some());
    assert!(spec.as_group_ref().is_none());
}

#[test]
fn test_dns_group_with_composition() {
    let yaml = r#"
{
  "dns_group": "full-dns",
  "dns_servers": [
    "base-dns",
    "fast-dns",
    "tls://1.1.1.1"
  ]
}
"#;
    let group: DnsConfigGroup = serde_json::from_str(yaml).unwrap();
    assert_eq!(group.dns_group, "full-dns");
    let servers = group.dns_servers.into_vec();
    assert_eq!(servers.len(), 3);
    assert!(servers[0].as_group_ref().is_some());
    assert_eq!(servers[0].as_group_ref(), Some("base-dns"));
    assert!(servers[1].as_group_ref().is_some());
    assert_eq!(servers[1].as_group_ref(), Some("fast-dns"));
    assert!(!servers[2].as_group_ref().is_some());
}

#[test]
fn test_dns_server_spec_attempts_default() {
    let yaml = r#""udp://8.8.8.8""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.attempts(), 1);
}

#[test]
fn test_dns_server_spec_attempts_custom() {
    let yaml = r#"{"url":"tls://8.8.8.8","server_name":"dns.google","attempts":3}"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.attempts(), 3);
}

#[test]
fn test_dns_server_spec_connect_timeout_default() {
    let yaml = r#""udp://8.8.8.8""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.connect_timeout_secs(), 5);
}

#[test]
fn test_dns_server_spec_connect_timeout_custom() {
    let yaml = r#"{"url":"tls://8.8.8.8","connect_timeout_secs":2}"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.connect_timeout_secs(), 2);
}

#[test]
fn test_dns_server_spec_timeout_secs_default() {
    let yaml = r#""udp://8.8.8.8""#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.timeout_secs(), 5);
}

#[test]
fn test_dns_server_spec_full_options() {
    let yaml = r#"
{
  "url": "https://1.1.1.1/dns-query",
  "server_name": "cloudflare-dns.com",
  "timeout_secs": 3,
  "connect_timeout_secs": 1,
  "attempts": 1,
  "ip_strategy": "ipv4_only"
}
"#;
    let spec: DnsServerSpec = serde_json::from_str(yaml).unwrap();
    assert_eq!(spec.timeout_secs(), 3);
    assert_eq!(spec.connect_timeout_secs(), 1);
    assert_eq!(spec.attempts(), 1);
    assert_eq!(spec.ip_strategy(), IpStrategy::Ipv4Only);
    assert_eq!(spec.server_name(), Some("cloudflare-dns.com"));
}
