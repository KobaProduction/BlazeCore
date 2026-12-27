use super::AmneziaConfig;

#[test]
fn invalid_profile_fields_are_redacted() {
    for profile in [
        serde_json::json!({"version":"3.1","header_protection_key":"sensitive-value"}),
        serde_json::json!({"version":"3.1","sensitive-value":true}),
        serde_json::json!({"version":"3.1","h1":"sensitive-value"}),
        serde_json::json!({"version":"sensitive-value"}),
    ] {
        let error = serde_json::from_value::<AmneziaConfig>(profile).unwrap_err();
        assert!(!error.to_string().contains("sensitive-value"));
    }
}

#[test]
fn profile_uses_a_mapping() {
    for yaml in ["null", "[]", "[\"3.1\"]", "\"3.1\""] {
        assert!(serde_json::from_str::<AmneziaConfig>(yaml).is_err());
    }
}

use crate::config::types::wireguard::{WireguardClientRecord, WireguardServerRecord};
#[test]
fn missing_profiles_are_omitted_and_explicit_null_is_invalid() {
    let (mut client, mut server) = plain_configs();
    let plain_client = serde_json::from_value::<WireguardClientRecord<()>>(client.clone()).unwrap();
    let plain_server = serde_json::from_value::<WireguardServerRecord<()>>(server.clone()).unwrap();
    assert!(
        serde_json::to_value(plain_client)
            .unwrap()
            .get("amnezia")
            .is_none()
    );
    assert!(
        serde_json::to_value(plain_server)
            .unwrap()
            .get("amnezia")
            .is_none()
    );
    client["amnezia"] = serde_json::Value::Null;
    server["amnezia"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<WireguardClientRecord<()>>(client).is_err());
    assert!(serde_json::from_value::<WireguardServerRecord<()>>(server).is_err());
}
fn plain_configs() -> (serde_json::Value, serde_json::Value) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;

    let client = json!({
        "private_key": STANDARD.encode([7; 32]),
        "public_key": STANDARD.encode([8; 32]),
        "addresses": ["10.77.0.1/32"],
    });
    let server = json!({
        "private_key": STANDARD.encode([7; 32]),
        "addresses": ["10.77.0.1/32"],
        "peers": [],
    });
    (client, server)
}
#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn complete_profile(key: &str) -> serde_json::Value {
    serde_json::json!({
        "version": "3.1",
        "jc": 2, "jmin": 12, "jmax": 34,
        "s1": 12, "s2": 13, "s3": 14, "s4": 15,
        "h1": "101-103", "h2": "201-203", "h3": 301, "h4": "401-403",
        "i1": "<b 0xabad1dea>", "i2": "<r 5>", "i3": "<r 6>", "i4": "<r 7>", "i5": "<r 8>",
        "header_protection_key": key, "content_padding_addition": "10-20",
        "rekey_after_time": "80-100", "rekey_timeout": "2-4", "reject_after_time": "150-160",
        "keepalive_timeout": "7-9", "max_handshake_attempts": "12-15",
        "persistent_keepalive_interval": "20-30", "random_trailers": true, "disable_cookies": true,
    })
}
#[cfg(all(any(unix, windows), feature = "amneziawg"))]
#[test]
fn converts_and_redacts_the_complete_profile() {
    let key = "ac".repeat(32);
    let json = complete_profile(&key);
    let profile: AmneziaConfig = serde_json::from_value(json.clone()).unwrap();
    let debug = format!("{profile:?}");
    assert!(!debug.contains(&key));
    assert!(!debug.contains("abad1dea"));
    let expected = expected_config(&json);
    let config = profile.provider_config(1408).unwrap();
    assert!(config == expected);
    assert_eq!(config.init_packets.active_chains().count(), 5);
}
#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn expected_config(json: &serde_json::Value) -> awgtun::amnezia::Amnezia3Config {
    // Compare against the provider's own UAPI parser.
    let mut uapi = String::new();
    for (field, value) in json.as_object().unwrap() {
        if field != "version" {
            let text = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            uapi.push_str(&format!("{field}={text}\n"));
        }
    }
    awgtun::amnezia::Amnezia3Config::parse(&(uapi + "mtu=1408\n")).unwrap()
}
#[cfg(all(any(unix, windows), feature = "amneziawg"))]
#[test]
fn provider_rejects_invalid_or_oversized_profiles_without_echoing_fields() {
    use serde_json::json;
    for mut fields in [
        json!({"h1":2}),
        json!({"jc":2,"jmin":30,"jmax":20}),
        json!({"jc":1,"jmax":2049}),
        json!({"jc":256,"jmax":2048}),
        json!({"s1":1901}),
        json!({"s2":1957}),
        json!({"s3":1985}),
        json!({"s4":609}),
        json!({"i5":"<r 2049>"}),
        json!({"i5":"<r 1024><r 1025>"}),
        json!({"i5":"<r sensitive-value>"}),
    ] {
        fields["version"] = json!("3.1");
        let profile: AmneziaConfig = serde_json::from_value(fields).unwrap();
        let error = profile.validate(1408).unwrap_err();
        assert!(!error.to_string().contains("sensitive-value"));
    }
    check_maximum_datagram();
}
#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn check_maximum_datagram() {
    use serde_json::json;
    let profile: AmneziaConfig = serde_json::from_value(json!({
        "version":"3.1", "jc":1, "jmax":2048, "s1":1900, "s2":1956, "s3":1984,
        "s4":608, "i5":"<r 2048>"
    }))
    .unwrap();
    profile.validate(1408).unwrap();
}

#[cfg(not(any(unix, windows)))]
#[test]
fn profile_requires_unix_or_windows() {
    let profile: AmneziaConfig = serde_json::from_str(r#"{"version":"3.1"}"#).unwrap();
    assert_eq!(
        profile.validate(1408).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}
