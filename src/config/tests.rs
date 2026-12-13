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

#[test]
fn malformed_proxy_passwords_are_redacted_when_decoding_json() {
    let sentinel = 7315802492301441u64;
    for (client, protocol) in [
        (false, "socks"),
        (false, "http"),
        (false, "mixed"),
        (true, "socks"),
        (true, "http"),
    ] {
        let invalid = test_document(client, json!({"type": protocol, "password": sentinel}));
        let error = load_config_str(&invalid.to_string())
            .unwrap_err()
            .to_string();
        let pointer = if client {
            "/outbounds/test"
        } else {
            "/inbounds/test"
        };
        assert!(error.contains(pointer), "{error}");
        assert!(!error.contains(&sentinel.to_string()), "{error}");
        for valid in [
            json!({"type": protocol}),
            json!({"type": protocol, "password": null}),
            json!({"type": protocol, "password": sentinel.to_string()}),
        ] {
            assert!(load_config_str(&test_document(client, valid).to_string()).is_ok());
        }
    }
}

#[test]
fn malformed_shadowsocks_and_hysteria2_passwords_are_redacted() {
    let marker = 7315802492301441u64;
    let cipher = "2022-blake3-aes-128-gcm";
    for (client, protocol) in [
        (
            false,
            json!({"type": "shadowsocks", "cipher": cipher, "password": marker}),
        ),
        (
            true,
            json!({"type": "shadowsocks", "cipher": cipher, "password": marker}),
        ),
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
    ] {
        let invalid = test_document(client, protocol.clone());
        let error = load_config_str(&invalid.to_string())
            .unwrap_err()
            .to_string();
        let pointer = if client {
            "/outbounds/test"
        } else {
            "/inbounds/test"
        };
        assert!(error.contains(pointer), "{error}");
        assert!(!error.contains(&marker.to_string()), "{error}");
        assert!(!error.contains("symbol 95"), "{error}");

        if client {
            let error = serde_json::from_value::<super::ClientProxyConfig>(protocol.clone())
                .unwrap_err()
                .to_string();
            assert!(error.contains("password must be a string"), "{error}");
            assert!(!error.contains(&marker.to_string()), "{error}");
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
}

#[tokio::test]
async fn configuration_file_and_batch_byte_limits_are_inclusive() {
    use super::input::{MAX_CONFIG_BATCH_BYTES, MAX_CONFIG_FILE_BYTES};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bounded.json");
    let path_str = path.to_str().unwrap().to_owned();
    let mut bytes = vec![b' '; MAX_CONFIG_FILE_BYTES as usize];
    let minimal = br#"{"version":1}"#;
    bytes[..minimal.len()].copy_from_slice(minimal);
    std::fs::write(&path, &bytes).unwrap();
    let mut paths =
        vec![path_str.clone(); (MAX_CONFIG_BATCH_BYTES / MAX_CONFIG_FILE_BYTES) as usize];
    assert!(load_configs(&paths).await.unwrap().is_empty());

    let extra = dir.path().join("extra.json");
    std::fs::write(&extra, minimal).unwrap();
    paths.push(extra.to_str().unwrap().into());
    let error = load_configs(&paths).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("combined configuration files exceed 32 MiB")
    );
    assert!(error.to_string().contains("extra.json"));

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

    let invalid = test_document(
        false,
        json!({"type":"mixed","password":7315802492301441u64}),
    );
    let error = load_config_str(&invalid.to_string())
        .unwrap_err()
        .to_string();
    assert!(error.contains("/inbounds/test"), "{error}");
    assert!(!error.contains("7315802492301441"), "{error}");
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
        let mut config = test_document(
            false,
            json!({"type":"socks","password":"PASSWORD_SECRET_SENTINEL"}),
        );
        config["inbounds"]["test"]["tcp_settings"] = settings;
        std::fs::write(&path, config.to_string()).unwrap();
        let error = load_configs(&files).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let diagnostic = error.to_string();
        assert!(diagnostic.contains("/inbounds/test"), "{diagnostic}");
        assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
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

#[tokio::test]
async fn representative_examples_pass_native_validation() {
    for example in [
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
    ] {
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
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(
                &validated,
                &crate::socket_util::EgressSockets::Standalone,
            )
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        }
        assert!(!validated.configs.is_empty(), "{example}");
    }
}

enum OutboundCertificate<'a> {
    File(&'a Path),
    NamedFile(&'a Path),
    NamedData { name: &'a str, pem: &'a str },
}

async fn load_outbound_tls_config(
    config_path: &Path,
    outbounds: &[(OutboundCertificate<'_>, &Path)],
) -> Vec<Config> {
    let mut entries = Vec::new();
    let mut rules = Vec::new();
    for (index, (certificate, key_path)) in outbounds.iter().enumerate() {
        let cert = match certificate {
            OutboundCertificate::File(path) => json!(path),
            OutboundCertificate::NamedFile(path) => {
                entries.push(json!({"pem": "outbound-cert", "path": path}));
                json!("outbound-cert")
            }
            OutboundCertificate::NamedData { name, pem } => {
                entries.push(json!({"pem": name, "data": pem}));
                json!(name)
            }
        };
        rules.push(json!({
            "masks": format!("192.0.2.{}", index + 1),
            "action": "allow",
            "client_chain": {
                "address": "127.0.0.1:443",
                "protocol": {
                    "type": "tls", "cert": cert, "key": key_path, "protocol": {"type": "socks"}
                }
            }
        }));
    }
    entries.push(json!({
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": rules
    }));
    std::fs::write(
        config_path,
        blazecore_test_support::config::to_string(&entries).unwrap(),
    )
    .unwrap();
    load_configs(&[config_path.to_str().unwrap().into()])
        .await
        .unwrap()
}

fn assert_outbound_pems(configs: &ValidatedConfigs, expected_pairs: &[(&[u8], &[u8])]) {
    let [ResolvedConfig::Server(server)] = configs.configs.as_slice() else {
        panic!("expected one resolved server");
    };
    let rules: Vec<_> = server
        .rules
        .iter()
        .filter(|rule| matches!(&rule.action, ResolvedRuleActionConfig::Allow { .. }))
        .collect();
    assert_eq!(rules.len(), expected_pairs.len());
    for (index, (rule, &(cert, key))) in rules.iter().zip(expected_pairs).enumerate() {
        let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
            panic!("expected allow rule");
        };
        let chain = client_chains.iter().next().unwrap();
        let ResolvedClientHop::Single(client) = chain.hops.iter().next().unwrap() else {
            panic!("expected one outbound hop");
        };
        let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
            panic!("expected outbound TLS");
        };
        assert!(
            tls.cert.as_deref().map(str::as_bytes) == Some(cert),
            "rule {index}: resolved outbound certificate differs from the fixture"
        );
        assert!(
            tls.key.as_deref().map(str::as_bytes) == Some(key),
            "rule {index}: resolved outbound key differs from the fixture"
        );
    }
}

#[tokio::test]
async fn public_config_compilers_embed_named_and_inline_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let cert_path = directory.path().join("outbound.crt");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();

    for certificate in [
        OutboundCertificate::NamedFile(&cert_path),
        OutboundCertificate::File(&cert_path),
    ] {
        let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
        let sync = create_server_configs(configs.clone()).unwrap();
        let asynchronous = compile_configs(configs).await.unwrap();
        for validated in [sync, asynchronous] {
            assert_outbound_pems(&validated, &[(&cert, &key)]);
            assert_eq!(validated.reload_files.len(), 2);
            assert!(validated.reload_files.contains(&cert_path));
            assert!(validated.reload_files.contains(&key_path));
        }
    }
}

#[tokio::test]
async fn public_config_compilers_report_missing_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let (cert_path, key_path) = blazecore_test_support::certs::generate_test_cert_files().unwrap();

    let missing_cert = directory.path().join("missing.crt");
    let missing_key = directory.path().join("missing.key");
    for (certificate, key_path, missing) in [
        (
            OutboundCertificate::NamedFile(&missing_cert),
            key_path.as_ref(),
            "missing.crt",
        ),
        (
            OutboundCertificate::File(cert_path.as_ref()),
            missing_key.as_path(),
            "missing.key",
        ),
    ] {
        let configs = load_outbound_tls_config(&config_path, &[(certificate, key_path)]).await;
        let sync = create_server_configs(configs.clone());
        let asynchronous = compile_configs(configs).await;
        for (entry_point, result) in [
            ("create_server_configs", sync),
            ("compile_configs", asynchronous),
        ] {
            let error = result.err().expect("missing PEM must reject");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::NotFound,
                "{entry_point}: {error}"
            );
            assert!(
                error.to_string().contains(missing),
                "{entry_point}: {error}"
            );
        }
    }
}

#[tokio::test]
async fn public_config_compilers_preserve_path_like_named_pem() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let name = directory.path().join("named-certificate.pem");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&key_path, &key).unwrap();

    let certificate = OutboundCertificate::NamedData {
        name: name.to_str().unwrap(),
        pem: std::str::from_utf8(&cert).unwrap(),
    };
    let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
    let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
    assert_eq!(loaded, 1, "only the key is a file");
    assert_outbound_pems(&compile_configs(configs).await.unwrap(), &[(&cert, &key)]);
}

#[tokio::test]
async fn public_config_compilers_keep_colliding_pem_sources_distinct() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let cert_path = directory.path().join("a.crt");
    let key_a_path = directory.path().join("a.key");
    let key_b_path = directory.path().join("b.key");
    let (cert_a, key_a) = blazecore_test_support::certs::generate_test_cert().unwrap();
    let (cert_b, key_b) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_a_path, &key_a).unwrap();
    std::fs::write(&key_b_path, &key_b).unwrap();

    let name = format!("inlined-{}", cert_path.to_str().unwrap());
    let named = OutboundCertificate::NamedData {
        name: &name,
        pem: std::str::from_utf8(&cert_b).unwrap(),
    };
    let configs = load_outbound_tls_config(
        &config_path,
        &[
            (OutboundCertificate::File(&cert_path), &key_a_path),
            (named, &key_b_path),
        ],
    )
    .await;
    let validated = compile_configs(configs).await.unwrap();
    assert_outbound_pems(&validated, &[(&cert_a, &key_a), (&cert_b, &key_b)]);
}

async fn load_xhttp_carrier_config(path: &Path, protocol: serde_json::Value) -> Vec<Config> {
    let entries = json!([{
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": [{
            "masks": "0.0.0.0/0",
            "action": "allow",
            "client_chain": {"address": "upload.example:443", "protocol": protocol}
        }]
    }]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&entries).unwrap(),
    )
    .unwrap();
    load_configs(&[path.to_str().unwrap().into()])
        .await
        .expect("XHTTP carrier fixture must deserialize")
}

fn xhttp_tls_carrier(
    version: &str,
    fingerprint: Option<&str>,
    alpn: Option<&str>,
) -> serde_json::Value {
    let mut tls = json!({
        "type": "tls",
        "protocol": {
            "type": "xhttp",
            "mode": "packet-up",
            "http_version": version,
            "protocol": {"type": "socks"}
        }
    });
    if let Some(fingerprint) = fingerprint {
        tls["fingerprint"] = json!(fingerprint);
    }
    if let Some(alpn) = alpn {
        tls["alpn_protocols"] = json!([alpn]);
    }
    tls
}

#[tokio::test]
async fn xhttp_tls_validation_rejects_native_h2_fingerprints_without_alpn() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.json");
    let check = async |case: &str, protocol: serde_json::Value, rejects: bool| {
        let configs = load_xhttp_carrier_config(&path, protocol).await;
        let result = compile_configs(configs).await;
        if rejects {
            let error = result
                .err()
                .unwrap_or_else(|| panic!("{case}: compiled a TLS H2 carrier without ALPN"));
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{case}");
            assert_eq!(
                error.to_string(),
                "XHTTP H2 over TLS requires ALPN, but the TLS fingerprint suppresses it",
                "{case}"
            );
        } else {
            let configs = result.unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(configs.configs.len(), 1, "{case}");
        }
    };

    for fingerprint in ["hellorandomizednoalpn", "randomizednoalpn", "android"] {
        for (version, alpn, rejects) in [
            ("h2", None, true),
            ("auto", None, true),
            ("h1", None, false),
            ("auto", Some("http/1.1"), false),
        ] {
            check(
                &format!("{fingerprint} upload version={version}, ALPN={alpn:?}"),
                xhttp_tls_carrier(version, Some(fingerprint), alpn),
                rejects,
            )
            .await;
        }
    }

    for fingerprint in [None, Some("chrome")] {
        check(
            &format!("ALPN-capable H2 upload with fingerprint {fingerprint:?}"),
            xhttp_tls_carrier("h2", fingerprint, None),
            false,
        )
        .await;
    }

    for (version, rejects) in [("h2", true), ("h1", false)] {
        let protocol = json!({
            "type": "xhttp",
            "mode": "packet-up",
            "http_version": "h1",
            "protocol": {"type": "socks"},
            "download_settings": {
                "address": "download.example:443",
                "http_version": version,
                "security": {
                    "type": "tls",
                    "fingerprint": "hellorandomizednoalpn",
                    "protocol": {"type": "noop"}
                }
            }
        });
        check(
            &format!("H1 upload with TLS {version} download"),
            protocol,
            rejects,
        )
        .await;
    }
}

#[tokio::test]
async fn xhttp_tls_validation_preserves_browser_h2_with_no_alpn_native_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.json");
    let configs = load_xhttp_carrier_config(
        &path,
        xhttp_tls_carrier("h2", Some("hellorandomizednoalpn"), None),
    )
    .await;
    let validated = super::compile_for_runtime(
        configs,
        None,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Check,
    )
    .await
    .expect("browser-delegated packet-up TLS H2 must compile in check mode");
    let [ResolvedConfig::Server(server)] = validated.configs.as_slice() else {
        panic!("expected one resolved listener");
    };
    let rule = server.rules.iter().next().unwrap();
    let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
        panic!("expected one outbound rule");
    };
    let chain = client_chains.iter().next().unwrap();
    let ResolvedClientHop::Single(client) = chain.hops.iter().next().unwrap() else {
        panic!("expected a single outbound hop");
    };
    let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!("expected a TLS carrier");
    };
    let ResolvedClientProxyConfig::Xhttp(xhttp) = tls.protocol.as_ref() else {
        panic!("expected XHTTP inside TLS");
    };
    assert!(matches!(
        &xhttp.browser,
        crate::xhttp::browser::Route::PacketUp(crate::xhttp::browser::Dialer::Check)
    ));
}
