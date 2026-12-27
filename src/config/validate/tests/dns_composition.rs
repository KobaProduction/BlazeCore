use super::*;

use crate::address::{Address, NetLocationPortRange};
fn specs(names: &[&str]) -> NoneOrSome<DnsServerSpec> {
    let simple = |name: &str| DnsServerSpec::Simple(name.to_owned());
    match names {
        [name] => NoneOrSome::One(simple(name)),
        _ => NoneOrSome::Some(names.iter().map(|name| simple(name)).collect()),
    }
}

fn group(name: &str, servers: &[&str]) -> Config {
    group_specs(name, specs(servers))
}

fn group_specs(name: &str, dns_servers: NoneOrSome<DnsServerSpec>) -> Config {
    Config::DnsConfigGroup(DnsConfigGroup {
        policy: Default::default(),
        dns_group: name.into(),
        dns_servers,
        hosts: Default::default(),
        fake_ip: None,
    })
}

#[tokio::test]
async fn test_dns_group_composition_basic() {
    validate_configs_test(vec![
        group("base-dns", &["udp://8.8.8.8", "udp://8.8.4.4"]),
        group("full-dns", &["base-dns", "tls://1.1.1.1"]),
    ])
    .await
    .unwrap();
}
#[tokio::test]
async fn test_dns_group_composition_multi_level() {
    validate_configs_test(vec![
        group("level-a", &["udp://8.8.8.8"]),
        group("level-b", &["level-a", "udp://1.1.1.1"]),
        group("level-c", &["level-b", "system"]),
    ])
    .await
    .unwrap();
}
#[tokio::test]
async fn test_dns_group_composition_cycle_detected() {
    let configs = vec![
        group("group-a", &["group-b"]),
        group("group-b", &["group-a"]),
    ];
    let err = validate_configs_test(configs)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Circular dependency") || err.contains("cycle"),
        "{err}"
    );
}
#[tokio::test]
async fn test_dns_group_composition_unknown_ref() {
    let configs = vec![group("my-dns", &["nonexistent"])];
    let err = validate_configs_test(configs)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unknown group") || err.contains("nonexistent"),
        "{err}"
    );
}
fn bootstrap_spec() -> DnsServerSpec {
    DnsServerSpec::WithOptions {
        domains: Vec::new(),
        skip_fallback: false,
        final_query: false,
        url: "tls://8.8.4.4".into(),
        client_chain: NoneOrSome::None,
        bootstrap_url: Some("bootstrap-dns".into()),
        server_name: Some("dns.google".into()),
        ip_strategy: IpStrategy::default(),
        timeout_secs: 10,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: None,
    }
}
#[tokio::test]
async fn test_dns_group_composition_with_bootstrap() {
    let servers = NoneOrSome::Some(vec![
        DnsServerSpec::Simple("base-dns".into()),
        bootstrap_spec(),
    ]);
    validate_configs_test(vec![
        group("bootstrap-dns", &["udp://8.8.8.8"]),
        group("base-dns", &["tls://1.1.1.1"]),
        group_specs("full-dns", servers),
    ])
    .await
    .unwrap();
}
#[tokio::test]
async fn test_empty_dns_lists_use_default_resolver() {
    use crate::config::test_support::tun_config_for_platform;
    use serde_json::json;

    let configs = serde_json::from_value(json!([
        {"address": "127.0.0.1:1080", "protocol": {"type": "socks"}, "dns": {"servers": []}},
        tun_config_for_platform(json!({"device_fd": 42, "dns": {"servers": []}})),
    ]))
    .unwrap();
    let configs = validate_configs_test(configs).await.unwrap();
    assert_eq!(configs.len(), 2);
    for config in configs {
        let dns = match config {
            ResolvedConfig::Server(server) => server.dns.unwrap(),
            ResolvedConfig::TunServer(tun) => tun.settings.dns.unwrap(),
        };
        assert_eq!(dns.resolved_group(), None);
    }
}

fn dns_settings(servers: &[&str]) -> DnsConfig {
    DnsConfig {
        policy: Default::default(),
        hosts: Default::default(),
        fake_ip: None,
        servers: specs(servers),
    }
}
fn server(servers: &[&str]) -> Config {
    let ip = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST);
    let bind = NetLocationPortRange::new(ip, vec![1234]).unwrap();
    let dns = dns_settings(servers);
    let protocol = ServerProxyConfig::Http {
        username: None,
        password: None,
    };
    Config::Server(ServerConfig {
        name: None,
        sniff: false,
        bind_location: BindLocation::Address(OneOrSome::One(bind)),
        protocol,
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: direct_allow_rule(),
        dns: Some(dns),
    })
}
async fn resolved_group(configs: Vec<Config>) -> String {
    let configs = validate_configs_test(configs).await.unwrap();
    let ResolvedConfig::Server(server) = &configs[0] else {
        panic!("expected a server")
    };
    server
        .dns
        .as_ref()
        .unwrap()
        .resolved_group()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn test_server_dns_with_group_ref() {
    let configs = vec![group("my-dns", &["udp://8.8.8.8"]), server(&["my-dns"])];
    assert_eq!(resolved_group(configs).await, "my-dns");
}
#[tokio::test]
async fn test_server_dns_with_mixed_group_and_url() {
    let configs = vec![
        group("base-dns", &["udp://8.8.8.8"]),
        server(&["base-dns", "udp://1.1.1.1"]),
    ];
    assert!(resolved_group(configs).await.starts_with("__inline_dns_"));
}
#[tokio::test]
async fn test_server_dns_with_multiple_group_refs() {
    let configs = vec![
        group("fast-dns", &["udp://8.8.8.8"]),
        group("secure-dns", &["tcp://1.1.1.1"]),
        server(&["fast-dns", "secure-dns"]),
    ];
    assert!(resolved_group(configs).await.starts_with("__inline_dns_"));
}
#[tokio::test]
async fn test_server_dns_unknown_group_ref() {
    let err = validate_configs_test(vec![server(&["nonexistent-dns"])])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nonexistent-dns"), "{err}");
}
