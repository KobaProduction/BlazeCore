use super::*;

fn single(protocol: ClientProxyConfig) -> ClientChainHop {
    ClientChainHop::Single(ConfigSelection::Config(ClientConfig {
        protocol,
        ..Default::default()
    }))
}
#[test]
fn test_direct_connector_at_hop_0_allowed() {
    // Single direct connector at hop 0 should be allowed
    let hops = OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(
        ClientConfig::default(), // default is direct
    )));

    assert!(
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops)
            .is_ok()
    );
}

fn http_proxy_config() -> ClientProxyConfig {
    ClientProxyConfig::Http {
        username: None,
        password: None,
        resolve_hostname: false,
        http_version: Default::default(),
    }
}

fn socks_proxy_config() -> ClientProxyConfig {
    ClientProxyConfig::Socks {
        username: None,
        password: None,
        udp_mode: Default::default(),
    }
}

#[test]
fn test_direct_then_proxy_allowed() {
    // Direct at hop 0, proxy at hop 1 - should be allowed
    let hops = OneOrSome::Some(vec![
        ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default())),
        single(http_proxy_config()),
    ]);

    assert!(
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops)
            .is_ok()
    );
}

#[test]
fn test_proxy_then_proxy_allowed() {
    // Proxy at hop 0, proxy at hop 1 - should be allowed
    let hops = OneOrSome::Some(vec![
        single(http_proxy_config()),
        single(socks_proxy_config()),
    ]);

    assert!(
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops)
            .is_ok()
    );
}

#[test]
fn test_direct_at_hop_1_rejected() {
    // Direct at hop 1 should be rejected
    let hops = OneOrSome::Some(vec![
        single(http_proxy_config()),
        ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default())), // direct
    ]);

    let result =
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.to_string().contains("hop 1"));
}

#[test]
fn test_direct_in_middle_of_chain_rejected() {
    // Direct in the middle of a 3-hop chain should be rejected
    let hops = OneOrSome::Some(vec![
        single(http_proxy_config()),
        ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default())), // direct
        single(socks_proxy_config()),
    ]);

    let result =
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.to_string().contains("hop 1"));
}

#[test]
fn test_direct_in_pool_at_hop_0_allowed() {
    // Mixed pool at hop 0 with direct - should be allowed
    let hops = OneOrSome::One(ClientChainHop::Pool(OneOrSome::Some(vec![
        ConfigSelection::Config(ClientConfig::default()), // direct
        ConfigSelection::Config(ClientConfig {
            protocol: http_proxy_config(),
            ..Default::default()
        }),
    ])));

    assert!(
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops)
            .is_ok()
    );
}

#[test]
fn test_direct_in_pool_at_hop_1_rejected() {
    // Mixed pool at hop 1 with direct - should be rejected
    let hops = OneOrSome::Some(vec![
        single(http_proxy_config()),
        ClientChainHop::Pool(OneOrSome::Some(vec![
            ConfigSelection::Config(ClientConfig::default()), // direct
            ConfigSelection::Config(ClientConfig {
                protocol: socks_proxy_config(),
                ..Default::default()
            }),
        ])),
    ]);

    let result =
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.to_string().contains("hop 1"));
}

#[test]
fn test_three_hop_direct_first_then_proxies_allowed() {
    // Direct at hop 0, two proxies following - should be allowed
    let hops = OneOrSome::Some(vec![
        ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default())), // direct
        single(http_proxy_config()),
        single(socks_proxy_config()),
    ]);

    assert!(
        composition::validate(&crate::config::test_support::chain(ClientChain { hops }).hops)
            .is_ok()
    );
}
