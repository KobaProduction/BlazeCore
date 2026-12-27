use super::*;
use serde_json::json;

pub(super) fn tendns() {
    let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    let args = [
        "generate-tendns-txt",
        "--name",
        "example.com",
        "--entry",
        "nas:A:192.0.2.7",
    ];
    let output = generate_txt(&args, key);
    let stdout = String::from_utf8(output.stdout).unwrap();
    check_publication(&stdout, key);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(key));
    assert_tendns_rejects_missing_or_invalid_key(&args);
    assert_tendns_rejects_invalid_args(&args, key);
}

pub(super) fn vless() {
    for (args, expected_public_lengths, expected_private_lengths) in [
        (vec![], vec![1184], vec![64]),
        (
            vec![
                "--auth", "x25519", "--auth", "mlkem768", "--auth", "mlkem768",
            ],
            vec![32, 1184, 1184],
            vec![32, 64, 64],
        ),
    ] {
        assert_credentials(
            generated_credentials(&args),
            expected_public_lengths,
            expected_private_lengths,
        );
    }
    reject_invalid_arguments();
}

pub(super) fn reject_invalid_startup() {
    let directory = tempfile::Builder::new()
        .prefix("vless-invalid-")
        .tempdir()
        .unwrap();
    let credential = "mlkem768x25519plus.native.600s.private-key-must-not-appear";
    for protocol in [
        json!({"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000", "decryption": credential}),
        json!({"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000", "vision": true}),
        json!({"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000", "encryption_limits": {"max_sessions": 0}}),
    ] {
        check_invalid_protocol(directory.path(), protocol);
    }
}

pub(super) fn reject_wrong_side() {
    let directory = tempfile::Builder::new()
        .prefix("vless-wrong-side-")
        .tempdir()
        .unwrap();
    for server in [false, true] {
        verify_wrong_side(directory.path(), server);
    }
}

fn assert_tendns_rejects_missing_or_invalid_key(args: &[&str]) {
    for secret in [None, Some("invalid-key-must-not-appear")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
        command.args(args).env_remove("TENDNS_KEY");
        if let Some(secret) = secret {
            command.env("TENDNS_KEY", secret);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("TENDNS_KEY"));
        if let Some(secret) = secret {
            assert!(!stderr.contains(secret));
        }
    }
}

fn assert_tendns_rejects_invalid_args(args: &[&str], key: &str) {
    for invalid in [["--key", key], ["--entry", ":A:192.0.2.7"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(args)
            .args(invalid)
            .env("TENDNS_KEY", key)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{invalid:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(key));
    }
}

fn check_publication(stdout: &str, key: &str) {
    use tendns::{
        names::canonical_name,
        protocol::{self, Secret, Value},
        resolver::{Clock, SystemClock},
    };
    assert_eq!(stdout.lines().count(), 1);
    let publication = protocol::decrypt(
        stdout.trim().as_bytes(),
        &Secret::decode(key).unwrap(),
        &canonical_name("example.com").unwrap(),
        SystemClock.now().unwrap(),
    )
    .unwrap();
    assert_eq!(publication.entries.len(), 1);
    assert_eq!(publication.entries[0].subdomain, "nas");
    assert_eq!(
        publication.entries[0].value,
        Value::A("192.0.2.7".parse().unwrap())
    );
    assert!(!stdout.contains(key));
}

fn generate_txt(args: &[&str], key: &str) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(args)
        .env("TENDNS_KEY", key)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn assert_credentials(
    output: std::process::Output,
    expected_public_lengths: Vec<usize>,
    expected_private_lengths: Vec<usize>,
) {
    let values: serde_yaml::Value = serde_yaml::from_slice(&output.stdout).unwrap();
    assert_eq!(values.as_mapping().unwrap().len(), 2);
    let encryption = values["encryption"].as_str().unwrap();
    let decryption = values["decryption"].as_str().unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains(decryption));
    assert!(encryption.starts_with("mlkem768x25519plus.native.0rtt."));
    assert!(decryption.starts_with("mlkem768x25519plus.native.600s."));
    let public_lengths = credential_lengths(encryption);
    let private_lengths = credential_lengths(decryption);
    assert_eq!(public_lengths, expected_public_lengths);
    assert_eq!(private_lengths, expected_private_lengths);
}

fn credential_lengths(value: &str) -> Vec<usize> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    value
        .split('.')
        .skip(3)
        .map(|s| URL_SAFE_NO_PAD.decode(s).unwrap().len())
        .collect()
}

fn generated_credentials(args: &[&str]) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("generate-vless-encryption")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn reject_invalid_arguments() {
    for args in [
        vec!["--auth", "bad"],
        vec!["--rtt", "1rtt"],
        vec!["--lifetime", "0s"],
        vec!["--mode"],
        vec!["--mode", "random", "--mode", "native"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("generate-vless-encryption")
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

fn reject_startup(config: &Path, address: SocketAddr) {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("--no-reload")
        .arg(config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !diagnostic.contains("private-key-must-not-appear"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("Servers ready"), "{diagnostic}");
    assert!(std::net::TcpListener::bind(address).is_ok());
}

fn check_rejection(operation: &str, path: &Path, section: &str, address: SocketAddr) {
    let diagnostic = rejection_diagnostic(operation, path);
    assert!(
        diagnostic.contains(&format!("invalid_config_field at /{section}/test")),
        "{diagnostic}"
    );
    assert!(
        !diagnostic.contains("private-key-must-not-appear"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("Servers ready"));
    assert!(std::net::TcpListener::bind(address).is_ok());
}

fn rejection_diagnostic(operation: &str, path: &std::path::Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg(operation)
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn credentials_config(
    address: SocketAddr,
    server: bool,
) -> (serde_json::Value, &'static str, &'static str) {
    let protocol = json!({
        "type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000",
    });
    let mut config = json!({
        "version": 1,
        "inbounds": {"test": {
            "listen": address, "protocol": {"type": "socks"}, "routing": "main",
        }},
        "routing": {"main": {"default": {"type": "route", "target": "direct"}}},
    });
    let (section, field) = if server {
        config["inbounds"]["test"]["protocol"] = protocol;
        ("inbounds", "encryption")
    } else {
        config["outbounds"] = json!({"test": {"server": "127.0.0.1:443", "protocol": protocol}});
        config["routing"]["main"]["default"]["target"] = json!("test");
        ("outbounds", "decryption")
    };
    (config, section, field)
}

fn verify_wrong_side(directory: &Path, server: bool) {
    let address = available_address();
    let (mut config, section, field) = credentials_config(address, server);
    let path = directory.join("credentials.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let valid = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(&path)
        .output()
        .unwrap();
    assert!(valid.status.success(), "{valid:?}");

    config[section]["test"]["protocol"][field] = json!("private-key-must-not-appear");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    for operation in ["check", "--no-reload"] {
        check_rejection(operation, &path, section, address);
    }
}

fn check_invalid_protocol(directory: &Path, protocol: serde_json::Value) {
    let address = available_address();
    let config = directory.join("invalid.json");
    std::fs::write(
        &config,
        blazecore_test_support::config::to_string(
            &json!([{"address": address, "protocol": protocol}]),
        )
        .unwrap(),
    )
    .unwrap();
    reject_startup(&config, address);
}
