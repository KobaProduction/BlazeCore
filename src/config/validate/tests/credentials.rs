use super::*;

fn server_auth(kind: &str, mut fields: serde_json::Value) -> std::io::Result<()> {
    fields["type"] = kind.into();
    let protocol: ServerProxyConfig =
        serde_json::from_value(fields).map_err(std::io::Error::other)?;
    validate_server_auth(&protocol)
}

#[test]
fn tuic_requires_either_a_static_pair_or_managed_users() {
    use serde_json::json;
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    for (fields, valid) in [
        (json!({"managed_users":true}), true),
        (json!({"uuid":uuid,"password":"fixture"}), true),
        (
            json!({"uuid":uuid,"password":"fixture","managed_users":true}),
            false,
        ),
        (json!({"uuid":uuid,"managed_users":true}), false),
        (json!({"uuid":uuid,"password":""}), false),
        (json!({"uuid":uuid}), false),
        (json!({"password":"fixture"}), false),
        (json!({"managed_users":true,"managed_user":true}), false),
    ] {
        let result = server_auth("tuic", fields.clone());
        assert_eq!(result.is_ok(), valid, "{fields}: {result:?}");
    }
}

#[test]
fn managed_hysteria2_requires_one_source_of_credentials() {
    use serde_json::json;
    for (fields, valid) in [
        (json!({"managed_users":true}), true),
        (json!({"password":"fixture"}), true),
        (json!({"managed_users":true,"password":"fixture"}), false),
        (json!({"managed_users":false}), false),
        (json!({"password":""}), false),
        (json!({"managed_users":true,"managed_user":true}), false),
    ] {
        let result = server_auth("hysteria2", fields.clone());
        assert_eq!(result.is_ok(), valid, "{fields}: {result:?}");
    }
}

#[test]
fn managed_naiveproxy_requires_one_source_of_credentials() {
    use serde_json::json;
    for (fields, valid) in [
        (json!({"managed_users":true,"fallback":"/srv/public"}), true),
        (
            json!({"user":{"username":"fixture","password":"fixture"}}),
            true,
        ),
        (
            json!({"users":[{"username":"fixture","password":"fixture"}],"managed_users":true}),
            false,
        ),
        (json!({"users":[]}), false),
        (json!({"managed_users":false}), false),
        (json!({"managed_users":true,"managed_user":true}), false),
    ] {
        let result = server_auth("naiveproxy", fields.clone());
        assert_eq!(result.is_ok(), valid, "{fields}: {result:?}");
    }
}

use serde_json::Value;
#[test]
fn managed_anytls_requires_exclusive_authentication() {
    use serde_json::json;
    for (fields, message) in [
        (json!({"managed_users":true}), None),
        (json!({"user":{"password":"fixture"}}), None),
        (
            json!({"users":[{"password":"fixture"}],"managed_users":true}),
            Some("requires exactly one of users or managed_users"),
        ),
        (
            json!({"managed_users":false}),
            Some("requires exactly one of users or managed_users"),
        ),
        (
            json!({"managed_users":true,"fallback":"127.0.0.1:8080"}),
            Some("does not support authentication fallback"),
        ),
    ] {
        check_anytls(fields, message);
    }
}
fn check_anytls(fields: Value, message: Option<&str>) {
    let result = server_auth("anytls", fields);
    match message {
        Some(message) => assert!(result.unwrap_err().to_string().contains(message)),
        None => result.unwrap(),
    }
}

#[test]
fn server_secrets_must_be_nonempty() {
    use serde_json::json;
    for value in [
        json!({"type": "trojan", "password": ""}),
        json!({"type": "snell", "cipher": "aes-128-gcm", "password": ""}),
        json!({"type": "shadowsocks", "cipher": "aes-128-gcm", "password": ""}),
        json!({"type": "hysteria2", "password": ""}),
        json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": ""}),
    ] {
        check_passwords(value);
    }
    check_nested_passwords();
    check_short_key();
}
fn check_passwords(mut value: Value) {
    for password in ["", "do-not-log-this-secret", " "] {
        value["password"] = json!(password);
        let protocol = serde_json::from_value(value.clone()).unwrap();
        let result = validate_server_auth(&protocol);
        assert_eq!(result.is_ok(), !password.is_empty());
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!error.to_string().contains("do-not-log-this-secret"));
        }
    }
}
fn check_nested_passwords() {
    for password in ["", "do-not-log-this-secret"] {
        let protocol = serde_json::from_value(json!({
            "type": "trojan", "password": "do-not-log-this-secret",
            "shadowsocks": {"cipher": "aes-128-gcm", "password": password}
        }))
        .unwrap();
        assert_eq!(
            validate_server_auth(&protocol).is_ok(),
            !password.is_empty()
        );
        assert_multiuser_password("anytls", json!({"password": password}), password);
        assert_multiuser_password(
            "naive",
            json!({"password": password, "username": "user"}),
            password,
        );
    }
}
fn check_short_key() {
    let protocol = ServerProxyConfig::Shadowsocks {
        config: ShadowsocksConfig::Aead2022 {
            cipher: "aes-128-gcm".try_into().unwrap(),
            key_bytes: vec![0; 1].into_boxed_slice(),
            identity_keys: Vec::new(),
        },
        udp_enabled: true,
    };
    assert!(validate_server_auth(&protocol).is_err());
}

fn assert_multiuser_password(protocol_type: &str, user: serde_json::Value, password: &str) {
    use serde_json::json;
    let mut valid_user = user.clone();
    valid_user["password"] = json!("do-not-log-this-secret");
    for users in [user.clone(), json!([valid_user, user])] {
        let protocol = serde_json::from_value(json!({
            "type": protocol_type, "users": users
        }))
        .unwrap();
        let result = validate_server_auth(&protocol);
        assert_eq!(result.is_ok(), !password.is_empty());
        if let Err(error) = result {
            assert!(!error.to_string().contains("do-not-log-this-secret"));
        }
    }
}

#[test]
fn shadowsocks_identity_keys_validate_programmatic_clients_and_reject_servers() {
    for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"] {
        let cipher: crate::shadowsocks::ShadowsocksCipher = cipher.try_into().unwrap();
        let required = cipher.key_len();
        for (user_len, identity_len) in [
            (required, 0),
            (required, required),
            (required, required + 1),
            (0, required),
            (required + 1, required),
        ] {
            check_keys(cipher, user_len, identity_len);
        }
    }
}
fn check_keys(cipher: crate::shadowsocks::ShadowsocksCipher, user_len: usize, identity_len: usize) {
    let required = cipher.key_len();
    let expected = user_len == required
        && identity_len == required
        && matches!(cipher.name(), "aes-128-gcm" | "aes-256-gcm");
    let config = ShadowsocksConfig::Aead2022 {
        key_bytes: vec![0x33; user_len].into_boxed_slice(),
        identity_keys: vec![vec![0x11; identity_len].into_boxed_slice()],
        cipher,
    };
    check_client_keys(config.clone(), expected);
    let server = ServerProxyConfig::Shadowsocks {
        config,
        udp_enabled: true,
    };
    assert!(validate_server_auth(&server).is_err());
}
fn check_client_keys(config: ShadowsocksConfig, expected: bool) {
    let hop = NetLocation::from_str("192.0.2.1:8388", None).unwrap();
    let mut client = ClientProxyConfig::Shadowsocks {
        config: config.clone(),
        udp_enabled: true,
    };
    let result = validate_client_proxy_config(&mut client, &NamedPems::default(), &hop, None);
    assert_eq!(result.is_ok(), expected);
}
#[test]
fn proxy_users_require_a_single_unambiguous_source() {
    for kind in [
        "socks",
        "socks5",
        "http",
        "mixed",
        "http+socks",
        "socks+http",
    ] {
        let user = json!({"username":"alex","password":"one"});
        let second = json!({"username":"sam","password":"two"});
        assert!(server_auth(kind, json!({"users":[user,second]})).is_ok());
        assert!(server_auth(kind, json!({"managed_users":true})).is_ok());
        for fields in invalid_proxy_fields(&user) {
            assert!(
                server_auth(kind, fields.clone()).is_err(),
                "{kind} {fields}"
            );
        }
    }
}

fn invalid_proxy_fields(user: &serde_json::Value) -> Vec<serde_json::Value> {
    vec![
        json!({"users":[]}),
        json!({"users":null}),
        json!({"users":user}),
        json!({"user":[user]}),
        json!({"managed_user":true}),
        json!({"username":null,"password":null}),
        json!({"managed_users":false}),
        json!({"users":[user], "username":"test","password":"one"}),
        json!({"users":[user],"password":null}),
        json!({"users":[user],"managed_users":true}),
        json!({"users":[user,{"username":"alex","password":"changed"}]}),
        json!({"users":[{"username":"alex"}]}),
        json!({"users":[{"username":"","password":"a"}]}),
        json!({"users":[{"username":"a","password":""}]}),
        json!({"users":[{"username":"a","password":"a","extra":true}]}),
        json!({"username":"user","password":"pass","managed_users":true}),
    ]
}

#[test]
fn optional_server_auth_preserves_no_auth_and_http_empty_username() {
    for protocol in ["http", "socks", "mixed"] {
        check_optional(protocol);
        check_lengths(protocol);
    }
}
fn check_optional(protocol_type: &str) {
    for (username, password, http_valid, socks_valid) in [
        (None, None, true, true),
        (Some("user"), Some("secret"), true, true),
        (None, Some("secret"), true, false),
        (Some(""), Some("secret"), true, false),
        (Some("user"), None, false, false),
        (Some("user"), Some(""), false, false),
        (None, Some(""), false, false),
        (Some(""), None, false, false),
        (Some(""), Some(""), false, false),
    ] {
        let expected = if protocol_type == "http" {
            http_valid
        } else {
            socks_valid
        };
        check_pair(protocol_type, username, password, expected);
    }
}
fn check_pair(protocol_type: &str, username: Option<&str>, password: Option<&str>, expected: bool) {
    let mut fields = json!({"type":protocol_type});
    if let Some(user) = username {
        fields["username"] = json!(user);
    }
    if let Some(pass) = password {
        fields["password"] = json!(pass);
    }
    let protocol = serde_json::from_value(fields).unwrap();
    assert_eq!(
        validate_server_auth(&protocol).is_ok(),
        expected,
        "{protocol_type}: {username:?}, {password:?}"
    );
}
fn check_lengths(protocol_type: &str) {
    for value in [
        "a".to_string(),
        "a".repeat(255),
        "a".repeat(256),
        format!("{}a", "\u{e9}".repeat(127)),
        "\u{e9}".repeat(128),
    ] {
        for field in ["username", "password"] {
            check_limit(protocol_type, field, &value);
        }
    }
}
fn check_limit(protocol_type: &str, field: &str, value: &str) {
    let mut protocol = json!({
        "type": protocol_type, "username": "user", "password": "secret"
    });
    protocol[field] = json!(value);
    let protocol = serde_json::from_value(protocol).unwrap();
    assert_eq!(
        validate_server_auth(&protocol).is_ok(),
        protocol_type == "http" || value.len() <= 255,
        "{protocol_type}: {field}, {} bytes",
        value.len()
    );
}
