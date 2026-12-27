use super::*;
use std::net::{IpAddr, Ipv4Addr};

mod chains;
mod conditions;
mod hops;
mod legacy;

fn create_test_rule_config() -> RuleConfig {
    RuleConfig {
        criteria: RuleCriteria {
            description: None,
            expression: Expression::Legacy(OneOrSome::Some(vec![
                NetLocationMask::from("192.168.0.0/16:80").unwrap(),
                NetLocationMask::from("10.0.0.0/8:443").unwrap(),
            ])),
            ..Default::default()
        },
        action: test_action(),
    }
}
fn test_action() -> RuleActionConfig {
    RuleActionConfig::Allow {
        override_address: Some(NetLocation::from_ip_addr(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            8080,
        )),
        client_chains: NoneOrSome::One(ClientChain {
            hops: OneOrSome::One(ClientChainHop::Single(ConfigSelection::GroupName(
                "test-proxy-group".to_string(),
            ))),
        }),
    }
}
#[test]
fn test_rule_config_serialization() {
    let original = create_test_rule_config();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    println!("Rule config JSON:\n{json_str}");
    let deserialized: RuleConfig = serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.action,
        RuleActionConfig::Allow { .. }
    ));
}

#[test]
fn test_rule_config_block() {
    let json = r#"{
  "masks": "0.0.0.0/0",
  "action": "block"
}"#;
    let result: Result<RuleConfig, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    assert!(matches!(result.unwrap().action, RuleActionConfig::Block));
}

#[test]
fn test_rule_config_allow() {
    let json = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow"
}"#;
    let result: Result<RuleConfig, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    assert!(matches!(
        result.unwrap().action,
        RuleActionConfig::Allow { .. }
    ));
}

#[test]
fn test_rule_config_with_override() {
    let json = r#"{
  "masks": "0.0.0.0/0",
  "action": "allow",
  "override_address": "127.0.0.1:8080"
}"#;
    let result: Result<RuleConfig, _> = serde_json::from_str(json);
    assert!(result.is_ok());
    if let RuleActionConfig::Allow {
        override_address, ..
    } = result.unwrap().action
    {
        assert!(override_address.is_some());
    } else {
        panic!("Expected Allow action");
    }
}

fn allowed_chains(input: &str) -> NoneOrSome<ClientChain> {
    let rule: RuleConfig = serde_json::from_str(input).unwrap();
    let RuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!("Expected Allow action")
    };
    client_chains
}
