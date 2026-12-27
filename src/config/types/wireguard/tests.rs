use super::*;
use serde_json::{Value, json};

#[test]
fn wireguard_buffer_defaults_preserve_admission_and_explicit_overrides() {
    for server in [false, true] {
        for (limits, buffer, connections) in resource_cases() {
            let value = device(server, limits);
            for limits in read_limits(server, value) {
                assert_eq!(limits.tcp_buffer_size, buffer);
                let limits = device_limits(&limits);
                limits.validate().unwrap();
                assert_eq!(limits.tcp_connection_limit(), Some(connections));
            }
        }
    }
}
type ResourceCase = (Option<Value>, usize, usize);

fn resource_cases() -> [ResourceCase; 5] {
    [
        (None, 32768, 256),
        (Some(json!({})), 32768, 256),
        (Some(json!({"max_tcp_connections": 17})), 32768, 17),
        (Some(json!({"tcp_buffer_size": 131072})), 131072, 64),
        (
            Some(json!({"tcp_buffer_size": 262144, "tcp_memory_bytes": 268435456})),
            262144,
            256,
        ),
    ]
}
fn device(server: bool, limits: Option<Value>) -> Value {
    let mut value = json!({
        "private_key": STANDARD.encode([7; 32]),
        "addresses": ["10.77.0.1/32"],
    });
    if server {
        value["peers"] = json!([]);
    } else {
        value["public_key"] = json!(STANDARD.encode([8; 32]));
    }
    if let Some(limits) = limits {
        value["resource_limits"] = limits;
    }
    value
}
fn read_limits(server: bool, value: Value) -> [PacketResourceLimits; 2] {
    let text = serde_json::to_string(&value).unwrap();
    if server {
        let from_text: WireguardServerRecord<()> = serde_json::from_str(&text).unwrap();
        let from_value: WireguardServerRecord<()> = serde_json::from_value(value).unwrap();
        [from_text.resource_limits, from_value.resource_limits]
    } else {
        let from_text: WireguardClientRecord<()> = serde_json::from_str(&text).unwrap();
        let from_value: WireguardClientRecord<()> = serde_json::from_value(value).unwrap();
        [from_text.resource_limits, from_value.resource_limits]
    }
}
#[test]
fn wireguard_resource_limits_reject_unknown_fields_and_preserve_invalid_buffers() {
    for yaml in [
        r#"{"unknown":1}"#,
        r#"{"tcp_buffer_size":null}"#,
        r#"{"tcp_buffer_size":-1}"#,
    ] {
        let mut deserializer = serde_json::Deserializer::from_str(yaml);
        assert!(deserialize_resource_limits(&mut deserializer).is_err());
    }
    let mut deserializer = serde_json::Deserializer::from_str(r#"{"tcp_buffer_size":0}"#);
    let limits = deserialize_resource_limits(&mut deserializer).unwrap();
    assert_eq!(limits.tcp_buffer_size, 0);
    assert!(device_limits(&limits).validate().is_err());
}

#[test]
fn keys_roundtrip_without_debug_or_error_disclosure() {
    let secret = STANDARD.encode([7; 32]);
    let key: WireguardKey =
        serde_json::from_value(serde_json::Value::String(secret.clone())).unwrap();
    assert!(!format!("{key:?}").contains(&secret));
    let restored: WireguardKey =
        serde_json::from_str(&serde_json::to_string(&key).unwrap()).unwrap();
    assert_eq!(key.0, restored.0);
    for value in [r#""secret-value""#, "12345", r#"["secret-value"]"#, r#""""#] {
        let error = serde_json::from_str::<WireguardKey>(value)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("secret-value"));
    }
}
