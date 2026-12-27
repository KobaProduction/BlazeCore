use crate::{Process, available_address, reserve_address};
use serde_json::{Value, json};
type Pair = rcgen::CertifiedKey<rcgen::KeyPair>;
use std::{process::Command, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[tokio::test]
async fn persisted_acme_retry_is_reported_once_without_contacting_the_ca() {
    acme::retry().await
}

#[tokio::test]
async fn certificate_failures_are_visible_with_default_logging() {
    acme::failures().await
}

#[tokio::test]
async fn file_rotation_keeps_tcp_and_quic_tunnels_and_rejects_bad_reload() {
    rotation_roundtrip(RotationCase {
        named: true,
        no_reload: true,
    })
    .await;
}

#[tokio::test]
async fn legacy_file_references_rotate_without_triggering_config_reload() {
    rotation_roundtrip(RotationCase {
        named: false,
        no_reload: false,
    })
    .await;
}

async fn assert_no_reload(child: &mut Process, duration: Duration, phase: &str) {
    assert!(
        timeout(duration, async {
            loop {
                let line = child
                    .lines
                    .recv()
                    .await
                    .expect("process exited unexpectedly");
                assert!(
                    !line.contains("Servers ready") && !line.contains("Reload rejected"),
                    "unexpected reload during {phase}: {line}"
                );
            }
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn rejected_inbound_identities_recover_without_yaml_edits() {
    timeout(Duration::from_secs(60), async {
        for kind in ["legacy", "named-pem", "named-source"] {
            recover(kind).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reload_releases_retired_http01_ports_before_starting_proxy_listeners() {
    ports::restore().await
}

#[tokio::test]
async fn unused_named_pem_rejection_recovers_from_file_creation() {
    dependencies::activate().await
}

#[tokio::test]
async fn reload_only_pems_debounce_recover_and_stop_watching_removed_dependencies() {
    dependencies::monitor().await
}

#[test]
fn managed_check_has_no_network_state_or_bind_side_effects() {
    acme::managed_check()
}

#[derive(Clone, Copy)]
struct RotationCase {
    named: bool,
    no_reload: bool,
}

fn write_config(path: &std::path::Path, config: &impl serde::Serialize) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
}

fn with_default_logging(path: &std::path::Path) -> Process {
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1"])
        .arg(path)
        .env_remove("RUST_LOG")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    Process::from_child(child)
}

#[path = "certificates/acme.rs"]
mod acme;

#[path = "certificates/ports.rs"]
mod ports;

#[path = "certificates/dependencies.rs"]
mod dependencies;

#[path = "certificates/rotation.rs"]
mod rotation;
use rotation::*;

async fn recover(kind: &str) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let address = available_address();
    let cert_path = directory.path().join("new/cert.pem");
    let key_path = directory.path().join("new/key.pem");
    let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let mut child = start_original(&path, address).await;
    let config = identity_config(kind, address, &cert_path, &key_path);
    let _old = reject_identity(&path, address, config, &mut child).await;
    restore_identity(&cert_path, &key_path, &first, &mut child).await;
    replace_identity(&cert_path, &key_path, &first, &second, address).await;
    assert_no_reload(&mut child, Duration::from_millis(5500), kind).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn start_original(path: &std::path::Path, address: std::net::SocketAddr) -> Process {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&json!([
            {"address": address.to_string(), "protocol": {"type": "socks"}}
        ]))
        .unwrap(),
    )
    .unwrap();
    let mut child = Process::start(path, &[]);
    child.wait_for("Servers ready").await;
    child
}

fn identity_config(
    kind: &str,
    address: std::net::SocketAddr,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Vec<Value> {
    let mut target = json!({"cert": cert_path, "key": key_path, "protocol": {"type": "socks"}});
    let mut config = vec![];
    match kind {
        "named-source" => {
            config.push(json!({"certificate_source": "shared", "type": "files", "cert": cert_path, "key": key_path}));
            target = json!({"certificate_source": "shared", "protocol": {"type": "socks"}});
        }
        "named-pem" => {
            config.push(json!({"pem": "chain", "path": cert_path}));
            config.push(json!({"pem": "private", "path": key_path}));
            target["cert"] = json!("chain");
            target["key"] = json!("private");
        }
        _ => {}
    }
    config.push(json!({"address": address.to_string(), "protocol": {"type": "tls", "default_tls_target": target}}));
    config
}

async fn reject_identity(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    config: Vec<Value>,
    child: &mut Process,
) -> tokio::net::TcpStream {
    write_config(path, &config);
    child.signal(libc::SIGHUP);
    child.wait_for("Reload rejected").await;
    let mut old = TcpStream::connect(address).await.unwrap();
    old.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    old.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    old
}

async fn restore_identity(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    first: &Pair,
    child: &mut Process,
) {
    std::fs::create_dir(cert_path.parent().unwrap()).unwrap();
    std::fs::write(cert_path, first.cert.pem()).unwrap();
    std::fs::write(key_path, first.signing_key.serialize_pem()).unwrap();
    child.wait_for("Servers ready").await;
}

async fn replace_identity(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    first: &Pair,
    second: &Pair,
    address: std::net::SocketAddr,
) {
    let connector = trusted_connector(first, second);
    std::fs::write(cert_path, second.cert.pem()).unwrap();
    std::fs::write(key_path, second.signing_key.serialize_pem()).unwrap();
    timeout(Duration::from_secs(3), async {
        loop {
            let name = "proxy.test".try_into().unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let stream = connector.connect(name, socket).await.unwrap();
            if stream.get_ref().1.peer_certificates().unwrap()[0] == *second.cert.der() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

fn trusted_connector(first: &Pair, second: &Pair) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(first.cert.der().clone()).unwrap();
    roots.add(second.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(client))
}
