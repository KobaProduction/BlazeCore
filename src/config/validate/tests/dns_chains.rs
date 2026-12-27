use super::*;

use crate::config::types::ClientConfigGroup;
use serde_json::json;

fn chained(url: &str, chain: ClientChain) -> DnsServerSpec {
    DnsServerSpec::WithOptions {
        domains: Vec::new(),
        skip_fallback: false,
        final_query: false,
        url: url.into(),
        client_chain: NoneOrSome::One(chain),
        bootstrap_url: None,
        server_name: None,
        ip_strategy: IpStrategy::default(),
        timeout_secs: 10,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: None,
    }
}

fn dns(spec: DnsServerSpec) -> Config {
    Config::DnsConfigGroup(DnsConfigGroup {
        policy: Default::default(),
        hosts: Default::default(),
        fake_ip: None,
        dns_group: "test-dns".into(),
        dns_servers: NoneOrSome::One(spec),
    })
}

fn with_client(url: &str, client: ClientConfig) -> Vec<Config> {
    let name = "test-proxy";
    let group = ClientConfigGroup {
        group_type: Default::default(),
        default: None,
        client_group: name.into(),
        client_chains: OneOrSome::One(ConfigSelection::Config(client).into()),
    };
    let hop = ClientChainHop::Single(ConfigSelection::GroupName(name.into()));
    let chain = ClientChain {
        hops: OneOrSome::One(hop),
    };
    vec![Config::ClientConfigGroup(group), dns(chained(url, chain))]
}
async fn reject_socks(url: &str, expected: &str) {
    let client = ClientConfig {
        protocol: ClientProxyConfig::Socks {
            username: None,
            password: None,
            udp_mode: Default::default(),
        },
        ..Default::default()
    };
    let error = validate_configs_test(with_client(url, client))
        .await
        .unwrap_err();
    assert!(error.to_string().contains(expected), "{error}");
}

#[tokio::test]
async fn test_dns_system_with_client_chain_rejected() {
    let configs = vec![dns(chained("system", ClientChain::default()))];
    let error = validate_configs_test(configs).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("client_chain is not supported for system DNS"),
        "{error}"
    );
}

#[test]
fn dns_chain_aliases_expand_sequential_groups_in_order() {
    for field in ["client_chain", "client_chains"] {
        for chain in [
            json!(["a", "b"]),
            json!({"chain": ["a", "b"]}),
            json!([{"chain": ["a", "b"]}]),
        ] {
            check_alias(field, chain);
        }
    }
}
fn check_alias(field: &str, chain: serde_json::Value) {
    let configs = serde_json::from_value(json!([
            {"client_group":"a", "client_chain":{"address":"192.0.2.1:1080", "protocol":{"type":"socks"}}},
            {"client_group":"b", "client_chain":{"address":"192.0.2.2:1080", "protocol":{"type":"socks"}}},
            {"dns_group":"dns", "dns_servers":[{"url":"tcp://192.0.2.53", field:chain}]}
        ])).unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let chains = &validated.dns_groups[0].specs[0].client_chains;
    assert_eq!(chains.len(), 1);
    let addresses: Vec<_> = chains[0]
        .hops
        .iter()
        .map(|hop| {
            let ResolvedClientHop::Single(client) = hop else {
                panic!("expected a fixed hop")
            };
            client.address.to_string()
        })
        .collect();
    assert_eq!(addresses, ["192.0.2.1:1080", "192.0.2.2:1080"]);
}

#[test]
fn test_dns_native_cache_only_accepts_system_specs() {
    for url in [
        "system",
        "udp://192.0.2.1",
        "tcp://192.0.2.1",
        "tls://192.0.2.1",
        "https://192.0.2.1/dns-query",
        "h3://192.0.2.1/dns-query",
    ] {
        for seconds in [0, 7] {
            check_native_cache(url, seconds);
        }
    }
}
fn check_native_cache(url: &str, seconds: u32) {
    let source = json!([
        {"dns_group":"native","dns_servers":[{"url":url,"native_cache_secs":seconds}]},
        {"dns_group":"composed","dns_servers":"native"}
    ]);
    let result = create_server_configs(serde_json::from_value(source).unwrap());
    if url != "system" {
        let error = result.err().expect("non-system cache option must fail");
        assert!(
            error
                .to_string()
                .contains("native_cache_secs is only supported for system")
        );
        return;
    }
    let config = result.unwrap();
    assert_eq!(config.dns_groups.len(), 2);
    for group in config.dns_groups {
        assert_eq!(group.specs[0].native_cache_secs, seconds);
    }
}
#[test]
fn test_dns_split_examples_validate() {
    for profile in [
        include_str!("../../../../examples/dns_split.json"),
        include_str!("../../../../examples/dns_split_protected.json"),
    ] {
        create_server_configs(crate::config::load_config_str(profile).unwrap()).unwrap();
    }
}

#[test]
fn test_dns_tuning_example_validates() {
    create_server_configs(
        crate::config::load_config_str(include_str!("../../../../examples/dns_tuning.json"))
            .unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn test_dns_udp_with_proxy_chain_rejected() {
    reject_socks("udp://8.8.8.8", "UDP DNS only supports direct client_chain").await;
}
#[tokio::test]
async fn test_dns_udp_with_direct_chain_allowed() {
    validate_configs_test(with_client("udp://8.8.8.8", ClientConfig::default()))
        .await
        .unwrap();
}
#[tokio::test]
async fn test_dns_h3_with_proxy_chain_rejected() {
    reject_socks(
        "h3://1.1.1.1/dns-query",
        "H3 DNS only supports direct client_chain",
    )
    .await;
}
#[tokio::test]
async fn test_dns_h3_with_direct_chain_allowed() {
    validate_configs_test(with_client(
        "h3://1.1.1.1/dns-query",
        ClientConfig::default(),
    ))
    .await
    .unwrap();
}
#[tokio::test]
async fn test_dns_tcp_with_client_chain_allowed() {
    validate_configs_test(with_client("tcp://8.8.8.8", ClientConfig::default()))
        .await
        .unwrap();
}
#[tokio::test]
async fn test_dns_tls_with_client_chain_allowed() {
    validate_configs_test(with_client("tls://1.1.1.1", ClientConfig::default()))
        .await
        .unwrap();
}
#[tokio::test]
async fn test_dns_https_with_client_chain_allowed() {
    validate_configs_test(with_client(
        "https://1.1.1.1/dns-query",
        ClientConfig::default(),
    ))
    .await
    .unwrap();
}
