use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn create_test_client_config() -> ClientConfig {
    ClientConfig {
        name: None,
        control: None,
        target_strategy: Default::default(),
        bind_interface: NoneOrOne::One("eth0".to_string()),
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

#[test]
fn test_client_config_serialization() {
    let original = create_test_client_config();
    let yaml_str = serde_json::to_string(&original).expect("Failed to serialize");
    println!("Client config YAML:\n{yaml_str}");
    let deserialized: ClientConfig =
        serde_json::from_str(&yaml_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ClientProxyConfig::Socks { .. }
    ));
}

#[test]
fn test_rejects_unknown_field_in_vmess_client() {
    // Test ClientProxyConfig::Vmess directly
    let yaml = REJECTS_UNKNOWN_FIELD_IN_VMESS_CLIENT_YAML;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `unknown_option`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_rejects_unknown_field_in_tls_client_config() {
    // Test ClientProxyConfig::Tls directly
    let yaml = REJECTS_UNKNOWN_FIELD_IN_TLS_CLIENT_CONFIG_YAML;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `wrong_field`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_rejects_unknown_field_in_client_config() {
    // Test ClientConfig directly
    let yaml = REJECTS_UNKNOWN_FIELD_IN_CLIENT_CONFIG_YAML;
    let result: Result<ClientConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `invalid_client_field`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_client_proxy_config_direct() {
    let yaml = r#"{"type":"direct"}"#;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_ok());
    assert!(result.unwrap().is_direct());
}

#[test]
fn test_client_proxy_config_socks() {
    let yaml = r#"{"type":"socks","username":"user","password":"pass"}"#;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_ok());
    assert!(matches!(result.unwrap(), ClientProxyConfig::Socks { .. }));
}

#[test]
fn test_client_proxy_config_http() {
    let yaml = r#"{"type":"http"}"#;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_ok());
    assert!(matches!(result.unwrap(), ClientProxyConfig::Http { .. }));
}

#[test]
fn test_websocket_client_config() {
    let yaml = WEBSOCKET_CLIENT_CONFIG_YAML;
    let result: Result<ClientProxyConfig, _> = serde_json::from_str(yaml);
    assert!(result.is_ok());
    assert!(matches!(result.unwrap(), ClientProxyConfig::Websocket(_)));
}
const REJECTS_UNKNOWN_FIELD_IN_VMESS_CLIENT_YAML: &str = r#"
{
  "type": "vmess",
  "cipher": "aes-128-gcm",
  "user_id": "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4",
  "unknown_option": true
}
"#;

const REJECTS_UNKNOWN_FIELD_IN_TLS_CLIENT_CONFIG_YAML: &str = r#"
{
  "type": "tls",
  "verify": true,
  "wrong_field": "oops",
  "protocol": {
    "type": "socks"
  }
}
"#;

const REJECTS_UNKNOWN_FIELD_IN_CLIENT_CONFIG_YAML: &str = r#"
{
  "address": "127.0.0.1:9090",
  "protocol": {
    "type": "socks"
  },
  "invalid_client_field": "bad"
}
"#;

const WEBSOCKET_CLIENT_CONFIG_YAML: &str = r#"
{
  "type": "websocket",
  "matching_path": "/ws",
  "protocol": {
    "type": "direct"
  }
}
"#;
