use super::*;
// =========================================================================
// ClientChainHop tests (unchanged from before)
// =========================================================================

#[test]
fn test_client_chain_hop_single_group_ref() {
    let json = r#""my-proxy-group""#;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    assert!(matches!(
        result.unwrap(),
        ClientChainHop::Single(ConfigSelection::GroupName(_))
    ));
}

#[test]
fn test_client_chain_hop_single_inline_config() {
    let json = CLIENT_CHAIN_HOP_SINGLE_INLINE_CONFIG_JSON;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    assert!(matches!(
        result.unwrap(),
        ClientChainHop::Single(ConfigSelection::Config(_))
    ));
}

#[test]
fn test_client_chain_hop_pool_group_refs() {
    let json = CLIENT_CHAIN_HOP_POOL_GROUP_REFS_JSON;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    if let ClientChainHop::Pool(selections) = result.unwrap() {
        let vec: Vec<_> = selections.into_vec();
        assert_eq!(vec.len(), 2);
        assert!(matches!(&vec[0], ConfigSelection::GroupName(n) if n == "us-proxies"));
        assert!(matches!(&vec[1], ConfigSelection::GroupName(n) if n == "eu-proxies"));
    } else {
        panic!("Expected Pool");
    }
}

#[test]
fn test_client_chain_hop_pool_mixed() {
    let json = CLIENT_CHAIN_HOP_POOL_MIXED_JSON;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    if let ClientChainHop::Pool(selections) = result.unwrap() {
        let vec: Vec<_> = selections.into_vec();
        assert_eq!(vec.len(), 2);
        assert!(matches!(&vec[0], ConfigSelection::GroupName(_)));
        assert!(matches!(&vec[1], ConfigSelection::Config(_)));
    } else {
        panic!("Expected Pool");
    }
}

#[test]
fn test_client_chain_hop_pool_cannot_be_empty() {
    let json = r#"{"pool": []}"#;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("pool") || err.contains("empty"),
        "Error should mention pool or empty: {err}"
    );
}

#[test]
fn test_client_chain_hop_pool_single_item() {
    // OneOrSome allows a single item without array syntax
    let json = r#"{"pool": "my-proxy-group"}"#;
    let result: Result<ClientChainHop, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    if let ClientChainHop::Pool(selections) = result.unwrap() {
        let vec: Vec<_> = selections.into_vec();
        assert_eq!(vec.len(), 1);
        assert!(matches!(&vec[0], ConfigSelection::GroupName(n) if n == "my-proxy-group"));
    } else {
        panic!("Expected Pool");
    }
}

#[test]
fn test_rejects_both_client_proxies_and_client_chains() {
    let json = REJECTS_BOTH_CLIENT_PROXIES_AND_CLIENT_CHAINS_JSON;
    let result: Result<RuleConfig, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("cannot specify both"));
}

// =========================================================================
// Serialization tests
// =========================================================================

#[test]
fn test_chain_hop_serialization_roundtrip_single_group() {
    let original = ClientChainHop::Single(ConfigSelection::GroupName("my-group".to_string()));
    let json = serde_json::to_string(&original).unwrap();
    println!("Single group JSON: {json}");
    let deserialized: ClientChainHop = serde_json::from_str(&json).unwrap();
    assert!(matches!(
        deserialized,
        ClientChainHop::Single(ConfigSelection::GroupName(_))
    ));
}

#[test]
fn test_chain_hop_serialization_roundtrip_single_config() {
    let original = ClientChainHop::Single(ConfigSelection::Config(ClientConfig::default()));
    let json = serde_json::to_string(&original).unwrap();
    println!("Single config JSON: {json}");
    let deserialized: ClientChainHop = serde_json::from_str(&json).unwrap();
    assert!(matches!(
        deserialized,
        ClientChainHop::Single(ConfigSelection::Config(_))
    ));
}

#[test]
fn test_chain_hop_serialization_roundtrip_pool() {
    let original = ClientChainHop::Pool(OneOrSome::Some(vec![
        ConfigSelection::GroupName("group-a".to_string()),
        ConfigSelection::Config(ClientConfig::default()),
    ]));
    let json = serde_json::to_string(&original).unwrap();
    println!("Pool JSON: {json}");
    assert!(json.contains(r#""pool":"#));
    let deserialized: ClientChainHop = serde_json::from_str(&json).unwrap();
    assert!(matches!(deserialized, ClientChainHop::Pool(_)));
}

#[test]
fn test_client_chain_serialization_roundtrip() {
    let original = ClientChain {
        hops: OneOrSome::Some(vec![
            ClientChainHop::Single(ConfigSelection::GroupName("entry".to_string())),
            ClientChainHop::Single(ConfigSelection::GroupName("exit".to_string())),
        ]),
    };
    let json = serde_json::to_string(&original).unwrap();
    println!("ClientChain JSON:\n{json}");
    assert!(json.contains(r#""chain":"#));
    let deserialized: ClientChain = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.hops.len(), 2);
}

#[test]
fn test_multi_hop_chain() {
    let json = MULTI_HOP_CHAIN_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 1);
    let chain = client_chains.iter().next().unwrap();
    assert_eq!(chain.hops.len(), 2);
    // First hop is a pool
    assert!(matches!(
        chain.hops.iter().next().unwrap(),
        ClientChainHop::Pool(_)
    ));
    // Second hop is a single group ref
    assert!(matches!(
        chain.hops.iter().nth(1).unwrap(),
        ClientChainHop::Single(ConfigSelection::GroupName(_))
    ));
}

// =========================================================================
// Complex multi-chain scenarios
// =========================================================================

#[test]
fn test_direct_with_proxy_fallback() {
    // Round-robin between direct and a proxy chain
    let json = DIRECT_WITH_PROXY_FALLBACK_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 2);
}

#[test]
fn test_geographic_load_balancing() {
    // Different paths for different regions
    let json = GEOGRAPHIC_LOAD_BALANCING_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 3);
    let chains: Vec<_> = client_chains.iter().collect();
    assert_eq!(chains[0].hops.len(), 2); // us-entry, asia-exit
    assert_eq!(chains[1].hops.len(), 2); // eu-entry, asia-exit
    assert_eq!(chains[2].hops.len(), 1); // direct
}

#[test]
fn test_complex_multi_hop_with_pools() {
    // Per-hop load balancing within multi-chain selection
    let json = COMPLEX_MULTI_HOP_WITH_POOLS_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 3);
    let chains: Vec<_> = client_chains.iter().collect();

    // Chain 1: direct (1 hop)
    assert_eq!(chains[0].hops.len(), 1);

    // Chain 2: 3 hops, all pools
    assert_eq!(chains[1].hops.len(), 3);
    for hop in chains[1].hops.iter() {
        assert!(matches!(hop, ClientChainHop::Pool(_)));
    }

    // Chain 3: 2 hops
    assert_eq!(chains[2].hops.len(), 2);
}

const CLIENT_CHAIN_HOP_SINGLE_INLINE_CONFIG_JSON: &str = r#"{
  "address": "127.0.0.1:1080",
  "protocol": {
    "type": "socks"
  }
}"#;

const CLIENT_CHAIN_HOP_POOL_GROUP_REFS_JSON: &str = r#"{
  "pool": [
    "us-proxies",
    "eu-proxies"
  ]
}"#;

const CLIENT_CHAIN_HOP_POOL_MIXED_JSON: &str = r#"{
  "pool": [
    "my-proxy-group",
    {
      "address": "127.0.0.1:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ]
}"#;

const REJECTS_BOTH_CLIENT_PROXIES_AND_CLIENT_CHAINS_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_proxies": [
    "my-group"
  ],
  "client_chains": [
    {
      "chain": [
        "other-group"
      ]
    }
  ]
}"#;

const MULTI_HOP_CHAIN_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chain": [
    {
      "pool": [
        "entry-proxies-us",
        "entry-proxies-eu"
      ]
    },
    "exit-proxies"
  ]
}"#;

const DIRECT_WITH_PROXY_FALLBACK_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    {
      "chain": [
        "direct"
      ]
    },
    {
      "chain": [
        {
          "address": "proxy.example.com:1080",
          "protocol": {
            "type": "socks"
          }
        }
      ]
    }
  ]
}"#;

const GEOGRAPHIC_LOAD_BALANCING_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    {
      "chain": [
        "us-entry",
        "asia-exit"
      ]
    },
    {
      "chain": [
        "eu-entry",
        "asia-exit"
      ]
    },
    {
      "chain": [
        "direct"
      ]
    }
  ]
}"#;

const COMPLEX_MULTI_HOP_WITH_POOLS_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    {
      "chain": [
        "direct"
      ]
    },
    {
      "chain": [
        {
          "pool": [
            "entry-us-1",
            "entry-us-2",
            "entry-eu-1"
          ]
        },
        {
          "pool": [
            "middle-relay-a",
            "middle-relay-b"
          ]
        },
        {
          "pool": [
            "exit-asia",
            "exit-europe"
          ]
        }
      ]
    },
    {
      "chain": [
        "fast-entry",
        "fast-exit"
      ]
    }
  ]
}"#;
