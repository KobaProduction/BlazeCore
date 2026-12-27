use super::*;
use crate::config::{ClientProxyConfig, ConfigSelection};
use serde_json::json;
use std::path::PathBuf;

#[test]
fn named_pem_read_budget_counts_inline_and_duplicate_path_declarations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.pem");
    std::fs::write(&path, "four").unwrap();
    let configs: Vec<Config> = serde_json::from_value(json!([
        {"pem": "first", "path": path},
        {"pem": "second", "path": path},
        {"pem": "inline", "data": "two"}
    ]))
    .unwrap();
    // The inline entry's actual contents are three bytes.
    assert_eq!(read_named_pems(configs.clone(), 11).unwrap().1, 2);
    let error = read_named_pems(configs, 10).unwrap_err();
    assert!(
        error.to_string().contains("combined named PEM data"),
        "{error}"
    );
    assert!(error.to_string().contains("shared.pem"), "{error}");
}

#[test]
fn named_pem_expansion_budget_rejects_before_replacing_a_reference() {
    let mut pems = NamedPems::with_expansion_limit(5);
    pems.insert("shared".into(), "data".into());
    let mut first = "shared".into();
    embed_pem_from_map(&mut first, &pems).unwrap();
    let mut second = "shared".into();
    assert!(
        embed_pem_from_map(&mut second, &pems)
            .unwrap_err()
            .to_string()
            .contains("expanded named PEM")
    );
    assert_eq!(first, "data");
    assert_eq!(second, "shared");
    assert_eq!(pems.expansion_remaining(), 1);
}

#[test]
fn pem_path_classification_preserves_legacy_rules() {
    for (value, is_path) in [
        ("chain", false),
        ("", false),
        ("server.pem", true),
        ("server.crt", true),
        ("server.key", true),
        ("server.PEM", false),
        ("certs/server", true),
        (r"certs\server", true),
        ("  -----BEGIN CERTIFICATE-----\nabc/def", false),
    ] {
        assert_eq!(is_pem_file_path(value), is_path, "{value:?}");
    }
}

#[cfg(unix)]
fn download_cache(cache_dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(cache_dir).unwrap();
    std::fs::set_permissions(cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cache = cache_dir.join("rules.json");
    std::fs::write(
        &cache,
        r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o600)).unwrap();
    cache
}

#[cfg(unix)]
fn download_rule(base: &Path, cache_dir: &Path) -> (serde_json::Value, String, String) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certificate.cert.pem();
    let key = certificate.signing_key.serialize_pem();
    let cert_path = base.join("client.crt");
    let key_path = base.join("client.key");
    let cache = download_cache(cache_dir);
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();
    let rule = json!({
        "url": "https://remote.invalid/rules.json", "path": cache,
        "download": {"bootstrap_url": "system", "client_chain": {
            "address": "127.0.0.1:443", "protocol": {"type": "tls",
                "cert": cert_path, "key": key_path, "protocol": {"type": "socks"}}
        }}, "action": "block"
    });
    (rule, cert, key)
}

#[cfg(unix)]
fn download_server(rule: &serde_json::Value, override_rule: bool) -> serde_json::Value {
    if override_rule {
        json!({"address": "127.0.0.1:0", "protocol": {"type": "websocket", "targets": [
            {"protocol": {"type": "socks"}, "override_rules": [rule]}
        ]}})
    } else {
        json!({"address": "127.0.0.1:0", "protocol": {"type": "socks"}, "rules": [rule]})
    }
}

#[cfg(unix)]
fn assert_download(validated: &crate::config::ValidatedConfigs, cert: &str, key: &str) {
    let download = validated.remote_rules[0].download.as_ref().unwrap();
    let crate::config::ResolvedClientHop::Single(client) =
        download.client_chain.hops.iter().next().unwrap()
    else {
        panic!("expected inline client")
    };
    let crate::config::ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!("expected TLS")
    };
    assert_eq!(tls.cert.as_deref(), Some(cert));
    assert_eq!(tls.key.as_deref(), Some(key));
}

#[cfg(unix)]
#[tokio::test]
async fn remote_download_pem_paths_in_server_rules_and_overrides_are_embedded() {
    let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
    let cache_dir = dir.path().join("cache");
    let (rule, cert, key) = download_rule(dir.path(), &cache_dir);
    for override_rule in [false, true] {
        let server = download_server(&rule, override_rule);
        let configs = serde_json::from_value(
            json!([{"global_settings": {"rule_cache_dir": cache_dir}}, server]),
        )
        .unwrap();
        let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
        assert_eq!(loaded, 2);
        let validated = crate::config::compile_configs(configs).await.unwrap();
        assert_download(&validated, &cert, &key);
    }
}

#[tokio::test]
async fn named_pem_files_accept_exact_limit_and_reject_larger_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bounded.pem");
    let configs: Vec<Config> =
        serde_json::from_value(json!([{"pem": "bounded", "path": path}])).unwrap();
    let mut bytes = vec![b'X'; super::super::input::MAX_PEM_BYTES as usize];
    std::fs::write(&path, &bytes).unwrap();
    let (loaded, count) = convert_cert_paths(configs.clone()).await.unwrap();
    assert_eq!(count, 1);
    assert!(matches!(&loaded[0], Config::NamedPem(pem)
        if matches!(&pem.source, PemSource::Data(data) if data.as_bytes() == bytes)));
    bytes.push(b'X');
    std::fs::write(&path, bytes).unwrap();
    let async_error = convert_cert_paths(configs.clone()).await.unwrap_err();
    let blocking_error = super::convert_cert_paths_blocking(configs).unwrap_err();
    for error in [async_error, blocking_error] {
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("PEM file exceeds 1 MiB"));
        assert!(error.to_string().contains("bounded.pem"));
    }
}

#[cfg(unix)]
fn replace_with_pipe(dir: &Path, path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    let pipe = dir.join("pipe.pem");
    let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let replacement = dir.join("replacement.pem");
    symlink(&pipe, &replacement).unwrap();
    std::fs::rename(replacement, path).unwrap();
    pipe
}

#[cfg(unix)]
fn release_fifo_reader(pipe: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    // Release a reader left behind if blocking FIFO I/O regresses.
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(pipe),
    );
}

#[cfg(unix)]
async fn assert_pipe_rejected(configs: Vec<Config>, pipe: PathBuf) {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        convert_cert_paths(configs),
    )
    .await;
    if result.is_err() {
        release_fifo_reader(&pipe);
    }
    let error = result
        .expect("reject a FIFO without waiting for a writer")
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("PEM source must be a regular file")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn named_pem_follows_symlinks_and_rejects_fifo_targets_without_waiting() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("current.pem");
    let target = dir.path().join("first.pem");
    std::fs::write(&target, "fixture").unwrap();
    symlink(&target, &path).unwrap();
    let configs: Vec<Config> =
        serde_json::from_value(json!([{"pem": "current", "path": path}])).unwrap();
    assert_eq!(convert_cert_paths(configs.clone()).await.unwrap().1, 1);
    let pipe = replace_with_pipe(dir.path(), &path);
    assert_pipe_rejected(configs, pipe).await;
}

fn aliases(path: &Path) -> Vec<Config> {
    serde_json::from_value(json!([
            {"pem": "first", "path": path},
            {"pem": "second", "path": path},
            {"client_group": "outbound", "client_chains": {
                "address": "127.0.0.1:443", "protocol": {
                    "type": "tls", "cert": path, "key": path, "protocol": {"type": "socks"}
                }
            }}
    ]))
    .unwrap()
}

fn assert_last_alias(config: &Config) {
    let Config::ClientConfigGroup(group) = config else {
        panic!()
    };
    let crate::config::ClientGroupMember::Client(ConfigSelection::Config(client)) =
        group.client_chains.iter().next().unwrap()
    else {
        panic!()
    };
    let ClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!()
    };
    assert_eq!(tls.cert.as_deref(), Some("second"));
    assert_eq!(tls.key.as_deref(), Some("second"));
}

#[tokio::test]
async fn duplicate_path_aliases_preserve_declarations_and_last_name_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.pem");
    std::fs::write(&path, "fixture PEM data").unwrap();
    let configs = aliases(&path);
    let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(configs.len(), 3);
    for (config, name) in configs[..2].iter().zip(["first", "second"]) {
        let Config::NamedPem(pem) = config else {
            panic!()
        };
        assert_eq!(pem.pem, name);
        assert!(matches!(&pem.source, PemSource::Data(data) if data == "fixture PEM data"));
    }
    assert_last_alias(&configs[2]);
}

fn vision_config(vision_pointer: Option<&str>) -> Config {
    let target = |prefix: &str| {
        json!({
            "cert": format!("{prefix}.crt"), "key": format!("{prefix}.key"),
            "client_ca_certs": format!("{prefix}-ca.crt"), "vision": false,
            "protocol": {"type": "socks"}
        })
    };
    let mut value = json!({"address": "127.0.0.1:8443", "protocol": {
        "type": "tls", "tls_targets": {"proxy.test": target("named")},
        "default_tls_target": target("default")
    }});
    if let Some(pointer) = vision_pointer {
        *value.pointer_mut(pointer).unwrap() = true.into();
    }
    serde_json::from_value(value).unwrap()
}

fn expected_visits(count: usize) -> Vec<(String, bool)> {
    let expected = [
        ("named.crt", true),
        ("named.key", true),
        ("named-ca.crt", false),
        ("default.crt", true),
        ("default.key", true),
        ("default-ca.crt", false),
    ];
    expected[..count]
        .iter()
        .map(|(pem, identity)| ((*pem).to_owned(), *identity))
        .collect()
}

fn assert_vision(vision_pointer: Option<&str>, visit_count: usize, error_label: Option<&str>) {
    let mut config = vision_config(vision_pointer);
    let mut visited = Vec::new();
    let result = visit_config_pems(&mut config, &mut |pem, usage| {
        visited.push((pem.clone(), matches!(usage, PemUsage::ServerIdentity)));
    });
    assert_eq!(visited, expected_visits(visit_count));
    match error_label {
        None => result.unwrap(),
        Some(label) => {
            assert_eq!(
                result.unwrap_err().to_string(),
                format!(
                    "{label} config has vision=true but inner protocol is SOCKS (not VLESS). \
                         Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                         Either set vision=false or change the inner protocol to VLESS."
                )
            );
        }
    }
}

#[test]
fn tls_pem_traversal_preserves_roles_order_and_vision_labels() {
    for (vision_pointer, visit_count, error_label) in [
        (None, 6, None),
        (
            Some("/protocol/tls_targets/proxy.test/vision"),
            3,
            Some("TLS target 'proxy.test'"),
        ),
        (
            Some("/protocol/default_tls_target/vision"),
            6,
            Some("default TLS target"),
        ),
    ] {
        assert_vision(vision_pointer, visit_count, error_label);
    }
}

fn client(name: &str) -> serde_json::Value {
    json!({
        "address": "127.0.0.1:443",
        "protocol": {"type": "tls", "cert": format!("{name}.crt"),
            "key": format!("{name}.key"), "protocol": {"type": "socks"}}
    })
}

fn reload_server() -> serde_json::Value {
    json!(
        {"address": "127.0.0.1:8443", "transport": "quic",
            "quic_settings": {"cert": "live.crt", "key": "live.key", "client_ca_certs": "quic-ca.crt"},
            "protocol": {"type": "tls", "default_tls_target": {
                "cert": "live.crt", "key": "live.key", "client_ca_certs": ["named-ca", "inline.pem"],
                "protocol": {"type": "socks"}
            }, "shadowtls_targets": {"proxy.test": {
                "password": "test", "handshake": {"cert": "shadow.crt", "key": "shadow.key", "client_ca_certs": "shadow-ca.crt"},
                "protocol": {"type": "socks"},
                "override_rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("override")]}]
            }}},
            "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("rule")]}]}
    )
}

fn reload_configs() -> Vec<Config> {
    let value = json!([
        {"pem": "named-ca", "path": "ca.crt"},
        {"pem": "inline.pem", "data": "-----BEGIN CERTIFICATE-----\ninline"},
        reload_server(),
        {"client_group": "outbound", "client_chains": {
            "address": "127.0.0.1:443", "transport": "quic",
            "quic_settings": {"cert": "client-quic.crt", "key": "client-quic.key"},
            "protocol": {"type": "tls", "cert": "live.crt", "key": "outbound.key", "protocol": {"type": "socks"}}
        }},
        {"dns_group": "dns", "dns_servers": [{"url": "udp://127.0.0.1:53", "client_chain": [client("dns")]}]},
        {"device_fd": 42, "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("tun")]}]},
        {"rule_group": "rules", "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client("group")]}]},
        {"certificate_source": "acme", "type": "acme", "domains": ["proxy.test"],
            "directory_url": "http://127.0.0.1:9/directory", "state_dir": "unused", "ca_cert": "acme-ca.crt",
            "challenge": {"type": "http01", "listen": ["127.0.0.1:18080"]}}
    ]);
    serde_json::from_value(value).unwrap()
}

const RELOAD_PATHS: &[&str] = &[
    "ca.crt",
    "quic-ca.crt",
    "shadow.crt",
    "shadow.key",
    "shadow-ca.crt",
    "override.crt",
    "override.key",
    "rule.crt",
    "rule.key",
    "client-quic.crt",
    "client-quic.key",
    "live.crt",
    "outbound.key",
    "dns.crt",
    "dns.key",
    "tun.crt",
    "tun.key",
    "group.crt",
    "group.key",
    "acme-ca.crt",
];

#[test]
fn reload_dependencies_cover_pem_roles_without_live_server_identities() {
    let mut configs = reload_configs();
    let before = serde_json::to_string(&configs).unwrap();
    let paths = pem_reload_dependencies(&mut configs).unwrap();
    let mut expected = RELOAD_PATHS.iter().map(PathBuf::from).collect::<Vec<_>>();
    expected.sort();
    assert_eq!(paths, expected);
    assert_eq!(serde_json::to_string(&configs).unwrap(), before);
}

#[tokio::test]
async fn local_shadowtls_ca_paths_are_loaded_before_validation() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let ca = dir.path().join("ca.crt");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    let value = json!([{"address": "127.0.0.1:8443", "protocol": {
        "type": "tls", "shadowtls_targets": {"proxy.test": {
            "password": "test", "handshake": {"cert": cert.cert.pem(),
                "key": cert.signing_key.serialize_pem(), "client_ca_certs": ca},
            "protocol": {"type": "socks"}
        }}
    }}]);
    let configs = serde_json::from_value(serde_json::to_value(value).unwrap()).unwrap();
    let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
    assert_eq!(loaded, 1);
    super::super::create_server_configs(configs).unwrap();
}
