use super::*;

pub(super) async fn handshake_chains() {
    use serde_json::json;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let client = tls_client(&directory);
    for chain in [json!("fallback"), client.clone()] {
        for protocol in handshake_protocols(chain) {
            let config = json!([
                {"client_group": "fallback", "client_chains": [{"chain": [client.clone()]}, {"chain": [client.clone()]}]},
                {"address": available_address().to_string(), "protocol": protocol}
            ]);
            check_handshake(&path, config).await;
        }
    }
}

pub(super) async fn aliases() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let valid = format!(
        include_str!("templates/process/http.json.in"),
        occupied.local_addr().unwrap()
    );
    let mut empty_dns: serde_json::Value = serde_json::from_str(&valid).unwrap();
    empty_dns["dns"] = serde_json::json!({"default": {"servers": []}});
    let empty_dns = empty_dns.to_string();
    check_options(&path, &valid, &empty_dns);
    std::fs::remove_file(&path).unwrap();
    let mut child = Process::start(&path, &[]);
    assert_eq!(child.exit().await.code(), Some(1));
}

fn check_options(path: &std::path::Path, valid: &str, empty_dns: &str) {
    for option in ["--dry-run", "check"] {
        for (config, expected) in [
            (valid, 0),
            (empty_dns, 0),
            (
                r#"{"version":1,"inbounds":{"listener":{"listen":"127.0.0.1:1","transport":"udp","protocol":{"type":"http"},"routing":"main"}},"routing":{"main":{"default":{"type":"reject"}}}}"#,
                1,
            ),
            (r#"{"version":1,"inbounds":["#, 1),
        ] {
            check_alias(path, config, option, expected);
        }
    }
}

pub(super) async fn quic_allowlists() {
    use serde_json::json;
    let groups = json!({"key_exchange_groups": ["X25519MLKEM768"]});
    let direct = json!({"protocol": {"type": "direct"}});
    let guarded_direct =
        json!({"protocol": {"type": "direct"}, "transport": "quic", "quic_settings": groups});
    let guarded_proxy = json!({"address": "127.0.0.1:443", "protocol": {"type": "portforward"}, "transport": "quic", "quic_settings": groups});
    for chain in [
        json!([guarded_direct]),
        json!([direct, guarded_proxy]),
        json!([direct, {"pool": ["guarded"]}]),
    ] {
        let config = json!([
            {"client_group": "guarded", "client_chains": [guarded_proxy]},
            {"address": "0.0.0.0:0", "protocol": {"type": "http"}, "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": chain}]}
        ]);
        reject_quic(config).await;
    }
}

pub(super) async fn partial_bind() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first = available_address();
    for config in [
        format!(
            include_str!("templates/process/shared_listener.json.in"),
            occupied.local_addr().unwrap(),
            first = first
        ),
        format!(
            include_str!("templates/process/distinct_listeners.json.in"),
            occupied.local_addr().unwrap(),
            first = first
        ),
    ] {
        check_bind_failure(&path, config, first).await;
    }
}

pub(super) fn handshake_protocols(chain: serde_json::Value) -> [serde_json::Value; 2] {
    use serde_json::json;
    [
        json!({"type": "tls", "reality_targets": {"example.com": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "dest": "example.com:443", "dest_client_chain": chain,
            "protocol": {"type": "socks"}
        }}}),
        json!({"type": "tls", "shadowtls_targets": {"example.com": {
            "password": "test", "handshake": {
                "address": "example.com:443", "client_chain": chain
            }, "protocol": {"type": "socks"}
        }}}),
    ]
}

async fn check_handshake(path: &Path, config: serde_json::Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["check", "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut child = Process::start(path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
}

fn check_alias(path: &Path, config: &str, option: &str, expected: i32) {
    std::fs::write(path, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([option, "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
}

async fn reject_quic(config: serde_json::Value) {
    let config_file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::fs::write(
        config_file.path(),
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    for mode in ["--dry-run", "--no-reload"] {
        let mut process = Process::start(config_file.path(), &[mode]);
        process.wait_for("QUIC key_exchange_groups").await;
        assert_eq!(process.exit().await.code(), Some(1));
    }
}

async fn check_bind_failure(path: &Path, config: String, first: SocketAddr) {
    std::fs::write(path, config).unwrap();
    let mut child = Process::start(path, &["--no-reload"]);
    assert_eq!(child.exit().await.code(), Some(1));
    std::net::TcpListener::bind(first).unwrap();
}

fn tls_client(directory: &tempfile::TempDir) -> serde_json::Value {
    use serde_json::json;
    let cert_path = directory.path().join("client.pem");
    let key_path = directory.path().join("client.key");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    json!({"address": "127.0.0.1:443", "protocol": {
        "type": "tls", "cert": cert_path, "key": key_path,
        "protocol": {"type": "socks"}
    }})
}
