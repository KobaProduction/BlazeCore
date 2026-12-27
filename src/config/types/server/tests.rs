use super::*;
use serde_json::{Value, from_value, json, to_value};

mod protocols;
mod shadowtls;

fn assert_sniff(value: &Value, enabled: bool) {
    assert_eq!(
        value.get("sniff").and_then(Value::as_bool),
        enabled.then_some(true)
    );
}

fn check<T: serde::de::DeserializeOwned + serde::Serialize>(base: Value) {
    let config: T = from_value(base.clone()).unwrap();
    assert!(to_value(config).unwrap().get("sniff").is_none());
    for enabled in [false, true] {
        let mut input = base.clone();
        input["sniff"] = json!(enabled);
        let config: T = from_value(input).unwrap();
        let value = to_value(config).unwrap();
        assert_sniff(&value, enabled);
        let round_trip: T = from_value(value).unwrap();
        assert_sniff(&to_value(round_trip).unwrap(), enabled);
    }
    reject_invalid_sniff::<T>(base);
}
fn reject_invalid_sniff<T: serde::de::DeserializeOwned>(base: Value) {
    for value in [
        Value::Null,
        json!(1),
        json!({}),
        json!(["tls"]),
        json!("true"),
    ] {
        let mut input = base.clone();
        input["sniff"] = value;
        assert!(from_value::<T>(input).is_err());
    }
    let mut input = base;
    input["snif"] = json!(true);
    assert!(from_value::<T>(input).is_err());
}
#[test]
fn sniff_config_defaults_and_round_trips() {
    check::<ServerConfig>(json!({"address": "127.0.0.1:1080", "protocol": {"type": "socks"}}));
    check::<super::super::tun::TunConfig>(json!({"mtu": 1500}));
    check::<ServerConfig>(json!({
        "address": "127.0.0.1:51820",
        "protocol": {
            "type": "wireguard",
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": [],
            "peers": []
        },
        "rules": []
    }));
    verify_sniff_examples();
}
fn verify_sniff_examples() {
    for example in [
        include_str!("../../../../examples/sni_sniffing.json"),
        include_str!("../../../../examples/http_host_sniffing.json"),
    ] {
        crate::config::create_server_configs(crate::config::load_config_str(example).unwrap())
            .unwrap();
    }
}
fn bind_addresses(config: &ServerConfig) -> Vec<String> {
    let BindLocation::Address(addresses) = &config.bind_location else {
        panic!("expected address bind location");
    };
    addresses
        .iter()
        .flat_map(|address| address.to_socket_addrs().unwrap())
        .map(|address| address.to_string())
        .collect()
}
#[test]
fn test_rejects_invalid_upstream_field() {
    let json = REJECTS_INVALID_UPSTREAM_FIELD_JSON;

    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(
        result.is_err(),
        "Should reject config with invalid 'upstream' field"
    );
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field") && err.contains("upstream"),
        "Error should mention 'upstream' as unknown field, got: {err}"
    );
}

#[test]
fn test_rejects_typo_in_field_name() {
    let json = REJECTS_TYPO_IN_FIELD_NAME_JSON;

    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(result.is_err(), "Should reject config with typo 'protocl'");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field") && err.contains("protocl"),
        "Error should mention 'protocl' as unknown field, got: {err}"
    );
}

#[test]
fn test_accepts_valid_server_config() {
    let json = ACCEPTS_VALID_SERVER_CONFIG_JSON;

    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(
        result.is_ok(),
        "Should accept valid server config: {:?}",
        result.err()
    );
}

#[test]
fn test_scalar_bind_address_remains_scalar() {
    let json = SCALAR_BIND_ADDRESS_REMAINS_SCALAR_JSON;

    let config: ServerConfig = serde_json::from_str(json).unwrap();
    assert!(matches!(
        &config.bind_location,
        BindLocation::Address(OneOrSome::One(_))
    ));

    let value = serde_json::to_value(&config).unwrap();
    let address = value.as_object().unwrap().get("address").unwrap();
    assert_eq!(address.as_str(), Some("127.0.0.1:8080"));
}

#[test]
fn test_accepts_multiple_bind_addresses() {
    let json = ACCEPTS_MULTIPLE_BIND_ADDRESSES_JSON;

    let config: ServerConfig = serde_json::from_str(json).unwrap();
    let socket_addrs = bind_addresses(&config);
    assert_eq!(
        socket_addrs,
        vec![
            "127.0.0.1:22223",
            "172.17.0.1:22223",
            "172.17.0.1:22224",
            "172.17.0.1:22225",
        ]
    );

    let serialized = serde_json::to_string(&config).unwrap();
    let round_tripped: ServerConfig = serde_json::from_str(&serialized).unwrap();
    assert_eq!(round_tripped.bind_location, config.bind_location);
}

#[test]
fn test_address_precedes_addresses_alias() {
    let json = ADDRESS_PRECEDES_ADDRESSES_ALIAS_JSON;

    let config: ServerConfig = serde_json::from_str(json).unwrap();
    assert_eq!(config.bind_location.to_string(), "127.0.0.1:8080");
}

#[test]
fn test_rejects_empty_bind_address_list() {
    let json = REJECTS_EMPTY_BIND_ADDRESS_LIST_JSON;

    assert!(serde_json::from_str::<ServerConfig>(json).is_err());
}

#[test]
fn test_accepts_valid_server_config_with_all_fields() {
    let json = ACCEPTS_VALID_SERVER_CONFIG_WITH_ALL_FIELDS_JSON;

    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(
        result.is_ok(),
        "Should accept valid server config with all fields: {:?}",
        result.err()
    );
}

#[test]
fn test_rejects_unknown_field_in_vmess_server() {
    let json = REJECTS_UNKNOWN_FIELD_IN_VMESS_SERVER_JSON;
    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `typo_field`"),
        "Error should mention unknown field: {err}"
    );
}

// Note: This test was for reject unknown fields in Shadowsocks config.
// After adding udp_enabled with #[serde(flatten)] for ShadowsocksConfig,
// serde can no longer enforce deny_unknown_fields due to a serde limitation.
// See: https://github.com/serde-rs/serde/issues/1547
//
// The test is kept here but modified to verify that the known fields work correctly.
#[test]
fn test_shadowsocks_with_udp_enabled() {
    let json = SHADOWSOCKS_WITH_UDP_ENABLED_JSON;
    let result: Result<ServerConfig, _> = serde_json::from_str(json);
    assert!(result.is_ok(), "Valid Shadowsocks config should parse");
    let config = result.unwrap();
    if let ServerProxyConfig::Shadowsocks { udp_enabled, .. } = config.protocol {
        assert!(!udp_enabled, "udp_enabled should be false");
    } else {
        panic!("Expected Shadowsocks protocol");
    }
}
const REJECTS_INVALID_UPSTREAM_FIELD_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "http"
  },
  "upstream": {
    "address": "127.0.0.1:443",
    "protocol": {
      "type": "vless",
      "user_id": "test-uuid"
    }
  }
}"#;

const REJECTS_TYPO_IN_FIELD_NAME_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocl": {
    "type": "http"
  }
}"#;

const ACCEPTS_VALID_SERVER_CONFIG_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "http"
  },
  "rules": [
    {
      "mask": "0.0.0.0/0",
      "action": "allow"
    }
  ]
}"#;

const SCALAR_BIND_ADDRESS_REMAINS_SCALAR_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "http"
  }
}"#;

const ACCEPTS_MULTIPLE_BIND_ADDRESSES_JSON: &str = r#"{
  "address": [
    "127.0.0.1:22223",
    "172.17.0.1:22223-22225"
  ],
  "protocol": {
    "type": "http"
  }
}"#;

const ADDRESS_PRECEDES_ADDRESSES_ALIAS_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "addresses": [
    "172.17.0.1:8080"
  ],
  "protocol": {
    "type": "http"
  }
}"#;

const REJECTS_EMPTY_BIND_ADDRESS_LIST_JSON: &str = r#"{
  "address": [],
  "protocol": {
    "type": "http"
  }
}"#;

const ACCEPTS_VALID_SERVER_CONFIG_WITH_ALL_FIELDS_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "http"
  },
  "transport": "tcp",
  "tcp_settings": {
    "no_delay": true
  },
  "rules": [
    {
      "mask": "0.0.0.0/0",
      "action": "allow"
    }
  ]
}"#;

const REJECTS_UNKNOWN_FIELD_IN_VMESS_SERVER_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "vmess",
    "cipher": "aes-128-gcm",
    "user_id": "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4",
    "typo_field": "should fail"
  }
}"#;

const SHADOWSOCKS_WITH_UDP_ENABLED_JSON: &str = r#"{
  "address": "127.0.0.1:8080",
  "protocol": {
    "type": "shadowsocks",
    "cipher": "aes-256-gcm",
    "password": "secret",
    "udp_enabled": false
  }
}"#;
