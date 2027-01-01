use std::path::Path;

use serde_json::{Value, json};

use super::{
    Config, ResolvedClientHop, ResolvedClientProxyConfig, ResolvedConfig, ResolvedRuleActionConfig,
    ValidatedConfigs, compile_configs, convert_cert_paths, create_server_configs, load_config_str,
    load_configs,
};

fn test_document(client: bool, protocol: Value) -> Value {
    if client {
        json!({
            "version": 1,
            "outbounds": {"test": {"server": "127.0.0.1:1080", "protocol": protocol}}
        })
    } else {
        json!({
            "version": 1,
            "inbounds": {
                "test": {
                    "listen": "127.0.0.1:1080",
                    "protocol": protocol,
                    "routing": "main"
                }
            },
            "routing": {"main": {"default": {"type": "reject"}}}
        })
    }
}

mod pem;
mod xhttp;

const MARKER: u64 = 7315802492301441;

fn assert_redaction(client: bool, protocol: Value) -> String {
    let invalid = test_document(client, protocol);
    let error = load_config_str(&invalid.to_string())
        .unwrap_err()
        .to_string();
    let pointer = if client {
        "/outbounds/test"
    } else {
        "/inbounds/test"
    };
    assert!(error.contains(pointer), "{error}");
    assert!(!error.contains(&MARKER.to_string()), "{error}");
    error
}
#[test]
fn malformed_proxy_passwords_are_redacted_when_decoding_json() {
    for (client, protocol) in [
        (false, "socks"),
        (false, "http"),
        (false, "mixed"),
        (true, "socks"),
        (true, "http"),
    ] {
        assert_redaction(client, json!({"type":protocol,"password":MARKER}));
        check_nullable_password(client, protocol);
        for valid in [
            json!({"type": protocol}),
            json!({"type": protocol, "password": MARKER.to_string()}),
        ] {
            assert!(load_config_str(&test_document(client, valid).to_string()).is_ok());
        }
    }
}

fn check_nullable_password(client: bool, protocol: &str) {
    let null = json!({"type":protocol,"password":null});
    if client {
        assert!(load_config_str(&test_document(true, null).to_string()).is_ok());
    } else {
        assert_redaction(false, null);
        assert_redaction(
            false,
            json!({"type":protocol,"users":[{"username":"fixture","password":MARKER}]}),
        );
    }
}

fn invalid_passwords() -> [(bool, Value); 6] {
    let marker = MARKER;
    let cipher = "2022-blake3-aes-128-gcm";
    let ss = json!({"type": "shadowsocks", "cipher": cipher, "password": marker});
    [
        (false, ss.clone()),
        (true, ss),
        (
            false,
            json!({"type": "shadowsocks", "cipher": cipher, "password": "AAAAAAAAAAAAAAAAAAAAA_=="}),
        ),
        (false, json!({"type": "hysteria2", "password": marker})),
        (true, json!({"type": "hy2", "password": marker})),
        (
            true,
            json!({"type": "hy2", "password": "valid", "obfs": {"type": "salamander", "password": marker}}),
        ),
    ]
}
fn assert_client_password_error(protocol: Value) {
    let error = serde_json::from_value::<super::ClientProxyConfig>(protocol)
        .unwrap_err()
        .to_string();
    assert!(error.contains("password must be a string"), "{error}");
    assert!(!error.contains(&MARKER.to_string()), "{error}");
}
#[test]
fn malformed_shadowsocks_and_hysteria2_passwords_are_redacted() {
    for (client, protocol) in invalid_passwords() {
        let error = assert_redaction(client, protocol.clone());
        assert!(!error.contains("symbol 95"), "{error}");

        if client {
            assert_client_password_error(protocol.clone());
        }

        let mut valid = protocol;
        if let Some(password) = valid.pointer_mut("/obfs/password") {
            *password = "valid".into();
        } else {
            valid["password"] = "AAAAAAAAAAAAAAAAAAAAAA==".into();
        }
        assert!(load_config_str(&test_document(client, valid).to_string()).is_ok());
    }
}

#[tokio::test]
async fn configuration_rejects_duplicate_names_across_files() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    let source = test_document(false, json!({"type": "socks"})).to_string();
    std::fs::write(&first, &source).unwrap();
    std::fs::write(&second, &source).unwrap();
    let error = load_configs(&[first, second].map(|path| path.to_str().unwrap().to_owned()))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("second.json"), "{error}");
    assert!(error.contains("duplicate"), "{error}");
}

#[test]
fn configuration_presets_share_protocol_values() {
    let config = load_config_str(
        r#"{
          "version": 1,
          "inbounds": {
            "first":{"listen":"127.0.0.1:1080","routing":"main","protocol":{"$use":"proxy"}},
            "second":{"listen":"127.0.0.1:1081","routing":"main","protocol":{"$use":"proxy"}}
          },
          "routing":{"main":{"default":{"type":"reject"}}},
          "presets":{"proxy":{"body":{"type":"socks"}}}
        }"#,
    )
    .unwrap();
    assert_eq!(
        config
            .iter()
            .filter(|entry| matches!(entry, Config::Server(_)))
            .count(),
        2
    );
}

fn check_credentials(fields: Value, valid: bool) {
    let mut protocol = fields;
    protocol["type"] = "socks".into();
    let mut config = test_document(true, protocol);
    let inbound = test_document(false, json!({"type":"socks"}));
    config["inbounds"] = inbound["inbounds"].clone();
    config["routing"] = json!({"main":{"default":{"type":"route","target":"test"}}});
    let result = load_config_str(&config.to_string()).and_then(create_server_configs);
    assert_eq!(result.is_ok(), valid);
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!error.to_string().contains("credential-marker"), "{error}");
    }
}
#[test]
fn socks_client_configuration_requires_both_credentials() {
    for (fields, valid) in [
        (json!({}), true),
        (
            json!({"username": "credential-marker", "password": "valid"}),
            true,
        ),
        (json!({"username": "credential-marker"}), false),
        (json!({"password": "credential-marker"}), false),
        (
            json!({"username": "", "password": "credential-marker"}),
            false,
        ),
    ] {
        check_credentials(fields, valid);
    }
}

async fn assert_batch_limit(dir: &Path, path_str: &str) {
    use super::input::{MAX_CONFIG_BATCH_BYTES, MAX_CONFIG_FILE_BYTES};
    let mut paths =
        vec![path_str.to_owned(); (MAX_CONFIG_BATCH_BYTES / MAX_CONFIG_FILE_BYTES) as usize];
    assert!(load_configs(&paths).await.unwrap().is_empty());

    let extra = dir.join("extra.json");
    std::fs::write(&extra, br#"{"version":1}"#).unwrap();
    paths.push(extra.to_str().unwrap().into());
    let error = load_configs(&paths).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("combined configuration files exceed 32 MiB")
    );
    assert!(error.to_string().contains("extra.json"));
}
#[tokio::test]
async fn configuration_file_and_batch_byte_limits_are_inclusive() {
    use super::input::MAX_CONFIG_FILE_BYTES;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bounded.json");
    let path_str = path.to_str().unwrap().to_owned();
    let mut bytes = vec![b' '; MAX_CONFIG_FILE_BYTES as usize];
    let minimal = br#"{"version":1}"#;
    bytes[..minimal.len()].copy_from_slice(minimal);
    std::fs::write(&path, &bytes).unwrap();
    assert_batch_limit(dir.path(), &path_str).await;
    bytes.push(b' ');
    std::fs::write(path, bytes).unwrap();
    let error = load_configs(&[path_str]).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configuration file exceeds 8 MiB")
    );
}

#[test]
fn text_configuration_uses_the_same_password_decoding_and_byte_limit() {
    let mut config = r#"{"version":1}"#.to_owned();
    config.extend(std::iter::repeat_n(
        ' ',
        super::input::MAX_CONFIG_FILE_BYTES as usize - config.len(),
    ));
    assert!(load_config_str(&config).unwrap().is_empty());
    config.push(' ');
    let error = load_config_str(&config).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configuration string exceeds 8 MiB")
    );
    assert_redaction(false, json!({"type":"mixed","password":MARKER}));
}

async fn assert_nested_error(path: &Path, settings: Value) {
    let files = [path.to_str().unwrap().into()];
    let mut config = test_document(
        false,
        json!({"type":"socks","password":"PASSWORD_SECRET_SENTINEL"}),
    );
    config["inbounds"]["test"]["tcp_settings"] = settings;
    std::fs::write(path, config.to_string()).unwrap();
    let error = load_configs(&files).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("/inbounds/test"), "{diagnostic}");
    assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
}
#[tokio::test]
async fn nested_parse_errors_include_source_and_field_context_without_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested.json");
    let files = [path.to_str().unwrap().into()];
    std::fs::write(&path, br#"{"version":1,"inbounds":["#).unwrap();
    let malformed = load_configs(&files).await.unwrap_err().to_string();
    assert!(malformed.contains(path.to_str().unwrap()), "{malformed}");
    assert!(malformed.contains("invalid_json"), "{malformed}");

    for settings in [
        json!({"no_delay":["VALUE_SECRET_SENTINEL"]}),
        json!({"unsupported_policy":"VALUE_SECRET_SENTINEL"}),
    ] {
        assert_nested_error(&path, settings).await;
    }
}

#[test]
fn loader_preserves_strict_document_structure() {
    for invalid in [
        "version: 1",
        "[]",
        "42",
        r#"{"version":1} {"version":1}"#,
        r#"{"version":1,"version":1}"#,
        r#"{"version":1,"unsupported_policy":"SECRET_SENTINEL"}"#,
    ] {
        let error = load_config_str(invalid).unwrap_err().to_string();
        assert!(!error.contains("SECRET_SENTINEL"), "{error}");
    }
    assert!(load_config_str(r#"{"version":1}"#).unwrap().is_empty());
}

#[test]
fn loader_reports_duplicate_json_key_with_pointer() {
    let config = r#"{
      "version":1,
      "inbounds":{"first":{"listen":"127.0.0.1:1080","listen":"127.0.0.1:1081"}}
    }"#;
    let error = load_config_str(config).unwrap_err().to_string();
    assert!(
        error.contains("duplicate") && error.contains("/inbounds/first/listen"),
        "{error}"
    );
}

#[test]
fn tcp_settings_reject_unknown_fields_for_servers_and_clients() {
    for client in [false, true] {
        let mut config = test_document(client, json!({"type":"socks"}));
        let endpoints = if client { "outbounds" } else { "inbounds" };
        config[endpoints]["test"]["tcp_settings"] = json!({"unsupported_policy":true});
        assert!(load_config_str(&config.to_string()).is_err());
        config[endpoints]["test"]["tcp_settings"] = json!({"no_delay":true});
        assert!(load_config_str(&config.to_string()).is_ok());
    }
}

const EXAMPLES: [&str; 11] = [
    "quickstart_socks.json",
    "socks_basic.json",
    "snell.json",
    "snell_forward_rules.json",
    "http_through_socks.json",
    "multi_hop_chain.json",
    "chain_groups.json",
    "clash_api.json",
    "url_test.json",
    "rule_sources.json",
    "rule_conditions.json",
];
#[tokio::test]
async fn representative_examples_pass_native_validation() {
    for example in EXAMPLES {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(example);
        let configs = load_configs(&[path.to_str().unwrap().into()])
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let (configs, _) = convert_cert_paths(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let validated = compile_configs(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        check_example(&validated, example);
    }
}
fn check_example(validated: &ValidatedConfigs, example: &str) {
    if validated.catalog.is_some() {
        crate::control::validation::validate_resources(
            validated,
            &crate::socket_util::EgressSockets::Standalone,
        )
        .unwrap_or_else(|error| panic!("{example}: {error}"));
    }
    assert!(!validated.configs.is_empty(), "{example}");
}

fn outbound_tls(action: &ResolvedRuleActionConfig) -> &super::resolved::ResolvedTlsClientConfig {
    let ResolvedRuleActionConfig::Allow { client_chains, .. } = action else {
        panic!("expected allow rule");
    };
    let chain = client_chains.iter().next().unwrap();
    let ResolvedClientHop::Single(client) = chain.hops.iter().next().unwrap() else {
        panic!("expected one outbound hop");
    };
    let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!("expected outbound TLS");
    };
    tls
}
