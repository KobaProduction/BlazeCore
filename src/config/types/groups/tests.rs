use super::*;
use crate::address::{NetLocation, NetLocationMask};
use crate::config::types::client::ClientProxyConfig;
use crate::config::types::rules::ClientChain;
use crate::config::types::rules::{ClientChainHop, RuleActionConfig};
use crate::config::types::transport::Transport;
use crate::option_util::NoneOrSome;
use std::net::{IpAddr, Ipv4Addr};

fn create_test_client_config() -> ClientConfig {
    ClientConfig {
        name: None,
        control: None,
        target_strategy: Default::default(),
        bind_interface: crate::option_util::NoneOrOne::One("eth0".to_string()),
        address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1080),
        protocol: ClientProxyConfig::Socks {
            username: Some("client_user".to_string()),
            password: Some("client_pass".to_string()),
            udp_mode: Default::default(),
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
    }
}

fn create_test_rule_config() -> RuleConfig {
    RuleConfig {
        criteria: super::super::rules::RuleCriteria {
            description: None,
            expression: crate::rules::Expression::Legacy(OneOrSome::Some(vec![
                NetLocationMask::from("192.168.0.0/16:80").unwrap(),
                NetLocationMask::from("10.0.0.0/8:443").unwrap(),
            ])),
            ..Default::default()
        },
        action: allow_action(),
    }
}
fn allow_action() -> RuleActionConfig {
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
mod aliases;
mod documents;
mod examples;
mod pem;
mod policies;

fn http_member() -> ClientGroupMember {
    ConfigSelection::Config(ClientConfig {
        name: None,
        control: None,
        target_strategy: Default::default(),
        bind_interface: crate::option_util::NoneOrOne::None,
        address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        protocol: ClientProxyConfig::Http {
            username: None,
            password: None,
            resolve_hostname: false,
            http_version: Default::default(),
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
    })
    .into()
}

#[test]
fn test_client_config_group() {
    let original = vec![Config::ClientConfigGroup(ClientConfigGroup {
        group_type: Default::default(),
        default: None,
        client_group: "test-client-group".to_string(),
        client_chains: OneOrSome::Some(vec![
            ConfigSelection::Config(create_test_client_config()).into(),
            http_member(),
        ]),
    })];
    assert_client_group(original);
}
fn assert_client_group(original: Vec<Config>) {
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: Vec<Config> = serde_json::from_str(&json_str).expect("Failed to deserialize");

    assert_eq!(deserialized.len(), 1);
    let Config::ClientConfigGroup(group) = &deserialized[0] else {
        panic!("Expected client config group");
    };
    assert_eq!(group.client_group, "test-client-group");
    match &group.client_chains {
        OneOrSome::Some(vec) => assert_eq!(vec.len(), 2),
        OneOrSome::One(_) => panic!("Expected Some(vec), got One"),
    }
}
#[test]
fn test_client_config_group_with_group_refs() {
    let json = CLIENT_CONFIG_GROUP_WITH_GROUP_REFS_JSON;
    let group: ClientConfigGroup = serde_json::from_str(json).unwrap();
    assert_eq!(group.client_group, "all-proxies");
    let proxies: Vec<_> = group.client_chains.into_vec();
    assert_eq!(proxies.len(), 2);
    assert!(
        matches!(&proxies[0], super::ClientGroupMember::Client(ConfigSelection::GroupName(n)) if n == "us-proxies")
    );
    assert!(
        matches!(&proxies[1], super::ClientGroupMember::Client(ConfigSelection::GroupName(n)) if n == "eu-proxies")
    );
}

#[test]
fn test_client_config_group_mixed() {
    let json = CLIENT_CONFIG_GROUP_MIXED_JSON;
    let group: ClientConfigGroup = serde_json::from_str(json).unwrap();
    let proxies: Vec<_> = group.client_chains.into_vec();
    assert_eq!(proxies.len(), 2);
    assert!(matches!(
        &proxies[0],
        super::ClientGroupMember::Client(ConfigSelection::GroupName(_))
    ));
    assert!(matches!(
        &proxies[1],
        super::ClientGroupMember::Client(ConfigSelection::Config(_))
    ));
}

const CLIENT_CONFIG_GROUP_WITH_GROUP_REFS_JSON: &str = r#"{
  "client_group": "all-proxies",
  "client_chains": [
    {
      "chain": [
        "us-proxies"
      ]
    },
    {
      "chain": [
        "eu-proxies"
      ]
    }
  ]
}"#;

const CLIENT_CONFIG_GROUP_MIXED_JSON: &str = r#"{
  "client_group": "mixed-group",
  "client_chains": [
    {
      "chain": [
        "other-group"
      ]
    },
    {
      "chain": [
        {
          "address": "127.0.0.1:1080",
          "protocol": {
            "type": "direct"
          }
        }
      ]
    }
  ]
}"#;

#[test]
fn test_rule_config_group() {
    let original = vec![Config::RuleConfigGroup(RuleConfigGroup {
        rule_group: "test-rule-group".to_string(),
        rules: OneOrSome::Some(vec![
            create_test_rule_config(),
            RuleConfig {
                criteria: Default::default(),
                action: RuleActionConfig::Block,
            },
        ]),
    })];

    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: Vec<Config> = serde_json::from_str(&json_str).expect("Failed to deserialize");

    assert_eq!(deserialized.len(), 1);
    let Config::RuleConfigGroup(group) = &deserialized[0] else {
        panic!("Expected rule config group");
    };
    assert_eq!(group.rule_group, "test-rule-group");
    assert!(matches!(&group.rules, OneOrSome::Some(values) if values.len() == 2));
}
