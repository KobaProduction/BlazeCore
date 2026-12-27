use super::*;
use crate::address::NetLocation;
use crate::config::{ResolvedClientChain, ResolvedClientProxyConfig};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::resolver::NativeResolver;
use std::net::{IpAddr, Ipv4Addr};

#[cfg(target_os = "linux")]
#[tokio::test]
async fn socket_initialization_failure_is_returned() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config: ResolvedClientConfig = crate::config::test_support::from_json_str(
        r#"
{
  "address": "127.0.0.1:443",
  "transport": "quic",
  "bind_interface": "blazecore-missing-interface",
  "protocol": {
    "type": "socks"
  }
}
"#,
    )
    .unwrap();
    let result = try_build_client_proxy_chain(
        OneOrSome::One(ResolvedClientHop::Single(config)),
        mock_resolver(),
        &resources,
    );
    assert!(result.is_err());
}

fn pool(clients: Vec<ResolvedClientConfig>) -> ResolvedClientHop {
    crate::config::composition::pool_choice(
        clients
            .into_iter()
            .map(|client| ResolvedClientChain {
                hops: OneOrSome::One(ResolvedClientHop::Single(client)),
            })
            .collect(),
    )
}

fn mock_resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

fn socks_config(port: u16) -> ResolvedClientConfig {
    ResolvedClientConfig {
        address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port),
        protocol: ResolvedClientProxyConfig::Socks {
            username: None,
            password: None,
            udp_mode: Default::default(),
        },
        ..Default::default()
    }
}

fn direct_config() -> ResolvedClientConfig {
    ResolvedClientConfig::default()
}

mod protocols;
#[test]
fn test_build_single_direct_hop() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = build_client_proxy_chain(
        OneOrSome::One(ResolvedClientHop::Single(direct_config())),
        mock_resolver(),
        &resources,
    );

    // Direct creates 1 socket connector, 0 proxy connectors
    assert_eq!(chain.num_hops(), 1);
    assert!(chain.supports_udp());
}

const INVALID_TRANSPORT: &str = r#"
{
  "address": "127.0.0.1:443",
  "protocol": {
    "type": "socks"
  },
  "transport": "quic",
  "quic_settings": {
    "key_exchange_groups": [
      "X25519"
    ]
  }
}
"#;
#[test]
fn flat_chain_preflight_validates_later_hops_before_creating_connectors() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let invalid_proxy = crate::config::test_support::from_json_str(
        r#"{"address":"127.0.0.1:443","protocol":{"type":"vless","user_id":"invalid"}}"#,
    )
    .unwrap();
    let invalid_transport = crate::config::test_support::from_json_str(INVALID_TRANSPORT).unwrap();
    let error = try_build_client_proxy_chain(
        OneOrSome::Some(vec![
            ResolvedClientHop::Single(invalid_proxy),
            ResolvedClientHop::Single(invalid_transport),
        ]),
        mock_resolver(),
        &resources,
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "QUIC key_exchange_groups requires a non-direct client at chain hop 0 with transport: quic"
    );
}

#[test]
fn test_build_single_proxy_hop() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = build_client_proxy_chain(
        OneOrSome::One(ResolvedClientHop::Single(socks_config(1080))),
        mock_resolver(),
        &resources,
    );

    // Single proxy creates 1 socket connector, 1 proxy connector
    assert_eq!(chain.num_hops(), 1);
}

#[test]
fn test_build_direct_then_proxy_chain() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = build_client_proxy_chain(
        OneOrSome::Some(vec![
            ResolvedClientHop::Single(direct_config()),
            ResolvedClientHop::Single(socks_config(1080)),
        ]),
        mock_resolver(),
        &resources,
    );

    // direct (hop 0) -> socks (hop 1)
    // InitialHopEntry::Direct + 1 subsequent hop = 2 hops total
    assert_eq!(chain.num_hops(), 2);
}

#[test]
fn test_build_two_proxy_hops() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = build_client_proxy_chain(
        OneOrSome::Some(vec![
            ResolvedClientHop::Single(socks_config(1080)),
            ResolvedClientHop::Single(socks_config(1081)),
        ]),
        mock_resolver(),
        &resources,
    );

    // socks1 (hop 0) -> socks2 (hop 1)
    assert_eq!(chain.num_hops(), 2);
}

#[test]
fn test_build_pool_at_hop0() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = build_client_proxy_chain(
        OneOrSome::One(pool(vec![socks_config(1080), socks_config(1081)])),
        mock_resolver(),
        &resources,
    );

    // Pool of 2 proxies at hop 0
    assert_eq!(chain.num_hops(), 1);
}

#[test]
fn test_build_empty_client_chains_creates_default() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let group = build_client_chain_group(NoneOrSome::None, mock_resolver(), &resources);
    // Default is a single direct chain
    assert!(group.supports_udp());
}

#[test]
fn test_build_client_chain_group_with_chains() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chains = NoneOrSome::Some(vec![
        ResolvedClientChain {
            hops: OneOrSome::One(ResolvedClientHop::Single(socks_config(1080))),
        },
        ResolvedClientChain {
            hops: OneOrSome::One(ResolvedClientHop::Single(direct_config())),
        },
    ]);
    let group = build_client_chain_group(chains, mock_resolver(), &resources);
    // 2 chains in group
    assert!(group.supports_udp()); // direct chain supports UDP
}

#[test]
fn test_direct_at_hop1_returns_error() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let result = try_build_client_proxy_chain(
        OneOrSome::Some(vec![
            ResolvedClientHop::Single(socks_config(1080)),
            ResolvedClientHop::Single(direct_config()),
        ]),
        mock_resolver(),
        &resources,
    );
    assert_eq!(
        result.err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn test_direct_in_pool_at_hop1_returns_error() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let result = try_build_client_proxy_chain(
        OneOrSome::Some(vec![
            ResolvedClientHop::Single(socks_config(1080)),
            pool(vec![socks_config(1081), direct_config()]),
        ]),
        mock_resolver(),
        &resources,
    );
    assert_eq!(
        result.err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn test_empty_chain_returns_error() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let result = try_build_client_proxy_chain(OneOrSome::Some(vec![]), mock_resolver(), &resources);
    assert_eq!(
        result.err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn test_find_first_proxy_address_direct_only() {
    let direct = direct_config();
    let hops = vec![direct];
    assert!(find_first_proxy_address(&hops).is_none());
}

#[test]
fn test_find_first_proxy_address_proxy_at_hop0() {
    let proxy = socks_config(1080);
    let hops = vec![proxy];
    let addr = find_first_proxy_address(&hops);
    assert!(addr.is_some());
    assert_eq!(addr.unwrap().port(), 1080);
}

#[test]
fn test_find_first_proxy_address_proxy_at_hop1() {
    let direct = direct_config();
    let proxy = socks_config(1080);
    let hops = vec![direct, proxy];
    let addr = find_first_proxy_address(&hops);
    assert!(addr.is_some());
    assert_eq!(addr.unwrap().port(), 1080);
}
