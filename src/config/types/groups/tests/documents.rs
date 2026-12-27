use super::*;
#[test]
fn test_config_error_messages() {
    // Test invalid config with no recognized fields
    let invalid_json = CONFIG_ERROR_MESSAGES_INVALID_JSON;

    let result: Result<Vec<Config>, _> = serde_json::from_str(invalid_json);
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    println!("Error for invalid config: {error_msg}");
    assert!(error_msg.contains("Unable to determine config type"));
    assert!(error_msg.contains("Found fields: "));
    assert!(error_msg.contains("foo"));
    assert!(error_msg.contains("baz"));
}

#[test]
fn test_server_config_with_addresses_alias() {
    let json = SERVER_CONFIG_WITH_ADDRESSES_ALIAS_JSON;

    let configs: Vec<Config> = serde_json::from_str(json).unwrap();
    let Config::Server(server) = &configs[0] else {
        panic!("expected server config");
    };
    assert_eq!(
        server.bind_location.to_string(),
        "127.0.0.1:22223, 172.17.0.1:22223-22225"
    );

    let serialized = serde_json::to_value(&configs[0]).unwrap();
    let mapping = serialized.as_object().unwrap();
    assert!(mapping.contains_key("address"));
    assert!(!mapping.contains_key("addresses"));
}

#[test]
fn managed_tun_with_no_device_name_accepts_addresses() {
    let config: Config = serde_json::from_str(
        r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.201/30"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ]
}"#,
    )
    .unwrap();
    let Config::TunServer(tun) = config else {
        panic!("expected managed TUN config");
    };
    assert!(tun.auto_route);
    assert!(tun.device_name.is_none());
    assert_eq!(tun.addresses, ["192.0.2.201/30".parse().unwrap()]);
}

#[test]
fn test_rejects_unknown_field_in_client_config_group() {
    let json = REJECTS_UNKNOWN_FIELD_IN_CLIENT_CONFIG_GROUP_JSON;
    let result: Result<Vec<Config>, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `extra_field`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_rejects_unknown_field_in_rule_config_group() {
    let json = REJECTS_UNKNOWN_FIELD_IN_RULE_CONFIG_GROUP_JSON;
    let result: Result<Vec<Config>, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `bogus_field`"),
        "Error should mention unknown field: {err}"
    );
}

const CONFIG_ERROR_MESSAGES_INVALID_JSON: &str = r#"[
  {
    "foo": "bar",
    "baz": "qux"
  }
]"#;

const SERVER_CONFIG_WITH_ADDRESSES_ALIAS_JSON: &str = r#"[
  {
    "addresses": [
      "127.0.0.1:22223",
      "172.17.0.1:22223-22225"
    ],
    "protocol": {
      "type": "http"
    }
  }
]"#;

const REJECTS_UNKNOWN_FIELD_IN_CLIENT_CONFIG_GROUP_JSON: &str = r#"[
  {
    "client_group": "my-proxies",
    "client_chains": [
      {
        "address": "127.0.0.1:9090",
        "protocol": {
          "type": "socks"
        }
      }
    ],
    "extra_field": "should fail"
  }
]"#;

const REJECTS_UNKNOWN_FIELD_IN_RULE_CONFIG_GROUP_JSON: &str = r#"[
  {
    "rule_group": "my-rules",
    "rules": [
      {
        "mask": "0.0.0.0/0",
        "action": "allow"
      }
    ],
    "bogus_field": 42
  }
]"#;
