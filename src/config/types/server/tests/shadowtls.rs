use super::super::*;
use std::net::{IpAddr, Ipv4Addr};
#[test]
fn test_shadowtls_handshake_serialization() {
    assert_local_serialization();
    assert_remote_serialization();
}
fn assert_local_serialization() {
    // Test local handshake with minimal fields
    let local = ShadowTlsLocalHandshake {
        cert: "server.crt".to_string(),
        key: "server.key".to_string(),
        alpn_protocols: NoneOrSome::Unspecified,
        client_ca_certs: NoneOrSome::Unspecified,
        client_fingerprints: NoneOrSome::Unspecified,
    };

    let json = serde_json::to_string(&local).unwrap();
    println!("Local handshake (minimal):\n{json}");

    // Should only contain cert and key
    assert!(json.contains(r#""cert":"#));
    assert!(json.contains(r#""key":"#));
    assert!(!json.contains(r#""alpn_protocols":"#));
    assert!(!json.contains(r#""client_ca_certs":"#));
    assert!(!json.contains(r#""client_fingerprints":"#));
}
fn assert_remote_serialization() {
    // Test remote handshake
    let remote = ShadowTlsRemoteHandshake {
        address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        client_chain: OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(
            ClientConfig::default(),
        ))),
    };

    let json = serde_json::to_string(&remote).unwrap();
    println!("Remote handshake (minimal):\n{json}");

    // Should contain address and client_chain
    assert!(json.contains(r#""address":"#));
    assert!(json.contains(r#""client_chain":"#));
}

#[test]
fn test_rejects_shadowtls_local_handshake_without_key() {
    // Test invalid handshake config with cert but missing key
    let invalid_missing_key = r#"{"cert": "server.crt"}"#;

    let result: Result<ShadowTlsServerHandshakeConfig, _> =
        serde_json::from_str(invalid_missing_key);
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    println!("Error for missing key: {error_msg}");
    assert!(error_msg.contains("Failed to parse local ShadowTLS handshake config"));
    assert!(error_msg.contains("missing field `key`"));
    assert!(error_msg.contains("Local handshake requires 'cert' and 'key' fields"));
}

#[test]
fn test_rejects_shadowtls_mixed_handshake_fields() {
    // Test invalid handshake config with mixed fields (cert + address)
    let invalid_mixed = REJECTS_SHADOWTLS_MIXED_HANDSHAKE_FIELDS_INVALID_MIXED;

    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(invalid_mixed);
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    println!("Error for mixed handshake fields: {error_msg}");
    // Since it has cert, it will try to parse as Local and reject the unknown 'address' field
    assert!(error_msg.contains("Failed to parse local ShadowTLS handshake config"));
    assert!(error_msg.contains("unknown field `address`"));
}

#[test]
fn test_rejects_shadowtls_unknown_handshake_fields() {
    // Test invalid handshake with unknown fields only
    let invalid_unknown = REJECTS_SHADOWTLS_UNKNOWN_HANDSHAKE_FIELDS_INVALID_UNKNOWN;

    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(invalid_unknown);
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    println!("Error for unknown handshake fields: {error_msg}");
    assert!(error_msg.contains("Unable to determine ShadowTLS handshake type"));
    assert!(error_msg.contains("Found fields:"));
    assert!(error_msg.contains("unknown_field"));
    assert!(error_msg.contains("another_field"));
}

#[test]
fn test_parses_shadowtls_local_and_remote_handshakes() {
    // Test valid local handshake
    let valid_local = PARSES_SHADOWTLS_LOCAL_AND_REMOTE_HANDSHAKES_VALID_LOCAL;

    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(valid_local);
    assert!(result.is_ok());
    assert!(matches!(
        result.unwrap(),
        ShadowTlsServerHandshakeConfig::Local(_)
    ));

    // Test valid remote handshake
    let valid_remote = r#"{"address": "example.com:443"}"#;

    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(valid_remote);
    assert!(result.is_ok());
    assert!(matches!(
        result.unwrap(),
        ShadowTlsServerHandshakeConfig::Remote(_)
    ));
}

#[test]
fn test_rejects_shadowtls_remote_handshake_without_address_value() {
    // Test invalid remote with missing address value
    let invalid_remote_syntax = r#"{"address": null}"#;

    let result: Result<ShadowTlsServerHandshakeConfig, _> =
        serde_json::from_str(invalid_remote_syntax);
    assert!(result.is_err());
    let error_msg = result.unwrap_err().to_string();
    println!("Error for invalid remote syntax: {error_msg}");
    // This will generate a parse error for NetLocation
    assert!(error_msg.contains("Failed to parse remote ShadowTLS handshake config"));
}

#[test]
fn test_rejects_unknown_field_in_shadowtls_local_handshake() {
    // Test ShadowTlsServerHandshakeConfig directly
    let json = REJECTS_UNKNOWN_FIELD_IN_SHADOWTLS_LOCAL_HANDSHAKE_JSON;
    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `bad_option`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_rejects_unknown_field_in_shadowtls_remote_handshake() {
    // Test ShadowTlsServerHandshakeConfig directly
    let json = REJECTS_UNKNOWN_FIELD_IN_SHADOWTLS_REMOTE_HANDSHAKE_JSON;
    let result: Result<ShadowTlsServerHandshakeConfig, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field `misspelled`"),
        "Error should mention unknown field: {err}"
    );
}

#[test]
fn test_shadowtls_remote_handshake_defaults_to_direct() {
    // When no client_chain or client_proxies is specified, should default to direct
    let json = r#"{"address": "example.com:443"}"#;
    let result: Result<ShadowTlsRemoteHandshake, _> = serde_json::from_str(json);
    assert!(result.is_ok(), "Should parse: {:?}", result.err());
    let handshake = result.unwrap();
    assert_eq!(handshake.client_chain.len(), 1);
    // Check it's a direct config
    if let ClientChainHop::Single(ConfigSelection::Config(config)) =
        handshake.client_chain.iter().next().unwrap()
    {
        assert!(config.protocol.is_direct());
    } else {
        panic!("Expected Single hop with direct Config");
    }
}

#[test]
fn test_shadowtls_remote_handshake_with_client_chain() {
    let json = SHADOWTLS_REMOTE_HANDSHAKE_WITH_CLIENT_CHAIN_JSON;
    let result: Result<ShadowTlsRemoteHandshake, _> = serde_json::from_str(json);
    assert!(result.is_ok(), "Should parse: {:?}", result.err());
    let handshake = result.unwrap();
    assert_eq!(handshake.client_chain.len(), 1);
}

#[test]
fn test_shadowtls_remote_handshake_with_deprecated_client_proxies() {
    // Should still work with deprecated client_proxies field
    let json = SHADOWTLS_REMOTE_HANDSHAKE_WITH_DEPRECATED_CLIENT_PROXIES_JSON;
    let result: Result<ShadowTlsRemoteHandshake, _> = serde_json::from_str(json);
    assert!(result.is_ok(), "Should parse: {:?}", result.err());
    let handshake = result.unwrap();
    assert_eq!(handshake.client_chain.len(), 1);
}

#[test]
fn test_shadowtls_remote_handshake_rejects_both_client_proxies_and_chain() {
    let json = SHADOWTLS_REMOTE_HANDSHAKE_REJECTS_BOTH_CLIENT_PROXIES_AND_CHAIN_JSON;
    let result: Result<ShadowTlsRemoteHandshake, _> = serde_json::from_str(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("cannot specify both"),
        "Error should mention cannot specify both: {err}"
    );
}

#[test]
fn test_shadowtls_remote_handshake_serialization_roundtrip() {
    let json = SHADOWTLS_REMOTE_HANDSHAKE_SERIALIZATION_ROUNDTRIP_JSON;
    let original: ShadowTlsRemoteHandshake = serde_json::from_str(json).unwrap();
    let serialized = serde_json::to_string(&original).unwrap();
    println!("Serialized:\n{serialized}");
    let deserialized: ShadowTlsRemoteHandshake = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized.client_chain.len(), original.client_chain.len());
}
const REJECTS_SHADOWTLS_MIXED_HANDSHAKE_FIELDS_INVALID_MIXED: &str = r#"{
  "cert": "server.crt",
  "address": "example.com:443"
}"#;

const REJECTS_SHADOWTLS_UNKNOWN_HANDSHAKE_FIELDS_INVALID_UNKNOWN: &str = r#"{
  "unknown_field": "value",
  "another_field": 123
}"#;

const PARSES_SHADOWTLS_LOCAL_AND_REMOTE_HANDSHAKES_VALID_LOCAL: &str = r#"{
  "cert": "server.crt",
  "key": "server.key"
}"#;

const REJECTS_UNKNOWN_FIELD_IN_SHADOWTLS_LOCAL_HANDSHAKE_JSON: &str = r#"{
  "cert": "server.crt",
  "key": "server.key",
  "bad_option": "value"
}"#;

const REJECTS_UNKNOWN_FIELD_IN_SHADOWTLS_REMOTE_HANDSHAKE_JSON: &str = r#"{
  "address": "example.com:443",
  "misspelled": true
}"#;

const SHADOWTLS_REMOTE_HANDSHAKE_WITH_CLIENT_CHAIN_JSON: &str = r#"{
  "address": "example.com:443",
  "client_chain": [
    {
      "address": "proxy.example.com:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ]
}"#;

const SHADOWTLS_REMOTE_HANDSHAKE_WITH_DEPRECATED_CLIENT_PROXIES_JSON: &str = r#"{
  "address": "example.com:443",
  "client_proxies": [
    {
      "address": "proxy.example.com:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ]
}"#;

const SHADOWTLS_REMOTE_HANDSHAKE_REJECTS_BOTH_CLIENT_PROXIES_AND_CHAIN_JSON: &str = r#"{
  "address": "example.com:443",
  "client_proxies": [
    {
      "address": "proxy1.example.com:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ],
  "client_chain": [
    {
      "address": "proxy2.example.com:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ]
}"#;

const SHADOWTLS_REMOTE_HANDSHAKE_SERIALIZATION_ROUNDTRIP_JSON: &str = r#"{
  "address": "example.com:443",
  "client_chain": [
    {
      "address": "proxy.example.com:1080",
      "protocol": {
        "type": "socks"
      }
    }
  ]
}"#;
