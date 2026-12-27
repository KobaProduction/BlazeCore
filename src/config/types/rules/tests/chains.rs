use super::*;
#[test]
fn test_client_chain_from_array_of_hops() {
    // Array syntax: [hop1, hop2, ...]
    let json = CLIENT_CHAIN_FROM_ARRAY_OF_HOPS_JSON;
    let chain: ClientChain = serde_json::from_str(json).unwrap();
    assert_eq!(chain.hops.len(), 2);
}

#[test]
fn test_client_chain_from_object_with_chain_key() {
    // Object syntax: { chain: [...] }
    let json = CLIENT_CHAIN_FROM_OBJECT_WITH_CHAIN_KEY_JSON;
    let chain: ClientChain = serde_json::from_str(json).unwrap();
    assert_eq!(chain.hops.len(), 2);
}

#[test]
fn test_client_chain_from_single_string() {
    // Single string: "group-name"
    let json = r#""my-proxy-group""#;
    let chain: ClientChain = serde_json::from_str(json).unwrap();
    assert_eq!(chain.hops.len(), 1);
    assert!(matches!(
        chain.hops.iter().next().unwrap(),
        ClientChainHop::Single(ConfigSelection::GroupName(n)) if n == "my-proxy-group"
    ));
}

#[test]
fn test_client_chain_from_inline_config() {
    // Inline config object (without 'chain' key)
    let json = CLIENT_CHAIN_FROM_INLINE_CONFIG_JSON;
    let chain: ClientChain = serde_json::from_str(json).unwrap();
    assert_eq!(chain.hops.len(), 1);
    assert!(matches!(
        chain.hops.iter().next().unwrap(),
        ClientChainHop::Single(ConfigSelection::Config(_))
    ));
}

#[test]
fn test_client_chain_differentiates_chain_key_from_proxy_config() {
    // Object with 'chain' key should be parsed as chain syntax
    let json_chain = CLIENT_CHAIN_DIFFERENTIATES_CHAIN_KEY_FROM_PROXY_CONFIG_JSON_CHAIN;
    let chain: ClientChain = serde_json::from_str(json_chain).unwrap();
    assert_eq!(chain.hops.len(), 2); // Two hops from the chain array

    // Object without 'chain' key should be parsed as inline proxy config
    let json_proxy = CLIENT_CHAIN_DIFFERENTIATES_CHAIN_KEY_FROM_PROXY_CONFIG_JSON_PROXY;
    let chain: ClientChain = serde_json::from_str(json_proxy).unwrap();
    assert_eq!(chain.hops.len(), 1); // Single hop from inline config
    assert!(matches!(
        chain.hops.iter().next().unwrap(),
        ClientChainHop::Single(ConfigSelection::Config(_))
    ));
}

#[test]
fn test_client_chain_empty_array_rejected() {
    let json = r#"[]"#;
    let result: Result<ClientChain, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("empty"), "Error should mention empty: {err}");
}

#[test]
fn test_client_chain_empty_chain_key_rejected() {
    let json = r#"{"chain": []}"#;
    let result: Result<ClientChain, _> = serde_json::from_str(json);
    assert!(result.is_err());
}

// =========================================================================
// client_chains (plural) tests - multiple chains for round-robin
// =========================================================================

#[test]
fn test_rule_config_with_single_client_chain_backward_compat() {
    // Using singular 'client_chain' should still work
    let json = RULE_CONFIG_WITH_SINGLE_CLIENT_CHAIN_BACKWARD_COMPAT_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 1);
    let chain = client_chains.iter().next().unwrap();
    assert_eq!(chain.hops.len(), 1);
}

#[test]
fn test_rule_config_with_multiple_chains_object_syntax() {
    // Multiple chains using object syntax { chain: [...] }
    let json = RULE_CONFIG_WITH_MULTIPLE_CHAINS_OBJECT_SYNTAX_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 3);
    let chains: Vec<_> = client_chains.iter().collect();
    assert_eq!(chains[0].hops.len(), 1); // direct
    assert_eq!(chains[1].hops.len(), 3); // proxy1, proxy2, proxy3
    assert_eq!(chains[2].hops.len(), 2); // proxy4, proxy5
}

#[test]
fn test_rule_config_with_multiple_chains_array_syntax() {
    // Multiple chains using bare array syntax [[...], [...]]
    let json = RULE_CONFIG_WITH_MULTIPLE_CHAINS_ARRAY_SYNTAX_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 3);
    let chains: Vec<_> = client_chains.iter().collect();
    assert_eq!(chains[0].hops.len(), 1);
    assert_eq!(chains[1].hops.len(), 3);
    assert_eq!(chains[2].hops.len(), 2);
}

#[test]
fn test_rule_config_with_mixed_chain_syntax() {
    // Mix of object and array syntax
    let json = RULE_CONFIG_WITH_MIXED_CHAIN_SYNTAX_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 3);
    let chains: Vec<_> = client_chains.iter().collect();
    assert_eq!(chains[0].hops.len(), 1); // [direct]
    assert_eq!(chains[1].hops.len(), 2); // chain: [proxy1, proxy2]
    assert_eq!(chains[2].hops.len(), 1); // my-proxy-group (single string)
}

#[test]
fn test_rule_config_defaults_to_unspecified() {
    // When no client_chains is specified, defaults to Unspecified
    let json = RULE_CONFIG_DEFAULTS_TO_UNSPECIFIED_JSON;
    let client_chains = allowed_chains(json);
    assert!(client_chains.is_unspecified());
}

#[test]
fn test_rule_config_chains_with_pools() {
    // Chains that contain pools at various hops
    let json = RULE_CONFIG_CHAINS_WITH_POOLS_JSON;
    let client_chains = allowed_chains(json);
    assert_eq!(client_chains.len(), 2);
    let chains: Vec<_> = client_chains.iter().collect();
    // First chain has 2 hops, first hop is a pool
    assert_eq!(chains[0].hops.len(), 2);
    assert!(matches!(
        chains[0].hops.iter().next().unwrap(),
        ClientChainHop::Pool(_)
    ));
}

const CLIENT_CHAIN_FROM_ARRAY_OF_HOPS_JSON: &str = r#"[
  "my-proxy-group",
  "exit-proxy"
]"#;

const CLIENT_CHAIN_FROM_OBJECT_WITH_CHAIN_KEY_JSON: &str = r#"{
  "chain": [
    "my-proxy-group",
    "exit-proxy"
  ]
}"#;

const CLIENT_CHAIN_FROM_INLINE_CONFIG_JSON: &str = r#"{
  "address": "127.0.0.1:1080",
  "protocol": {
    "type": "socks"
  }
}"#;

const CLIENT_CHAIN_DIFFERENTIATES_CHAIN_KEY_FROM_PROXY_CONFIG_JSON_CHAIN: &str = r#"{
  "chain": [
    "my-proxy",
    "exit-proxy"
  ]
}"#;

const CLIENT_CHAIN_DIFFERENTIATES_CHAIN_KEY_FROM_PROXY_CONFIG_JSON_PROXY: &str = r#"{
  "address": "127.0.0.1:1080",
  "protocol": {
    "type": "socks"
  }
}"#;

const RULE_CONFIG_WITH_SINGLE_CLIENT_CHAIN_BACKWARD_COMPAT_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chain": [
    "my-proxy-group"
  ]
}"#;

const RULE_CONFIG_WITH_MULTIPLE_CHAINS_OBJECT_SYNTAX_JSON: &str = r#"{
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
        "proxy1",
        "proxy2",
        "proxy3"
      ]
    },
    {
      "chain": [
        "proxy4",
        "proxy5"
      ]
    }
  ]
}"#;

const RULE_CONFIG_WITH_MULTIPLE_CHAINS_ARRAY_SYNTAX_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    [
      "direct"
    ],
    [
      "proxy1",
      "proxy2",
      "proxy3"
    ],
    [
      "proxy4",
      "proxy5"
    ]
  ]
}"#;

const RULE_CONFIG_WITH_MIXED_CHAIN_SYNTAX_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    [
      "direct"
    ],
    {
      "chain": [
        "proxy1",
        "proxy2"
      ]
    },
    "my-proxy-group"
  ]
}"#;

const RULE_CONFIG_DEFAULTS_TO_UNSPECIFIED_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow"
}"#;

const RULE_CONFIG_CHAINS_WITH_POOLS_JSON: &str = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "client_chains": [
    {
      "chain": [
        {
          "pool": [
            "entry-us",
            "entry-eu"
          ]
        },
        "exit-proxy"
      ]
    },
    {
      "chain": [
        "direct"
      ]
    }
  ]
}"#;
