use crate::{Process, available_address, roundtrip};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const BLOCK: &[u8] = br#"{"version":1,"rules":[{"ip_cidr":["127.0.0.0/8"]}]}"#;
const MISS: &[u8] = br#"{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#;

fn directory() -> tempfile::TempDir {
    let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
    std::fs::create_dir(dir.path().join("cache")).unwrap();
    std::fs::set_permissions(
        dir.path().join("cache"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    dir
}

fn cached(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now())
        .unwrap();
}

fn write_config(
    path: &Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    url: &str,
    interval: &str,
) -> serde_json::Value {
    let value = serde_json::json!([
        {"global_settings": {"rule_cache_dir": "./cache"}},
        {"address": address.to_string(), "protocol": {"type": "forward", "target": target.to_string()},
         "rules": [
            {"url": url, "path": "cache/rules.json", "update_interval": interval, "download": {"client_chain": "direct", "bootstrap_url": "system"}, "action": "block"},
            {"masks": {"any_destination": true}, "action": "allow"}
         ]}
    ]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&value).unwrap(),
    )
    .unwrap();
    value
}

async fn command(path: &Path, args: &[&str]) -> std::process::Output {
    let path = path.to_owned();
    let args: Vec<_> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(["-t", "1"])
            .args(args)
            .arg(path)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn request(listener: &TcpListener) -> TcpStream {
    timeout(Duration::from_secs(8), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 16384);
        }
        stream
    })
    .await
    .unwrap()
}

async fn respond(mut stream: TcpStream, body: &[u8]) {
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
}

async fn blocked(address: std::net::SocketAddr) {
    timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _ = stream.write_all(b"denied").await;
        assert!(stream.read_u8().await.is_err());
    })
    .await
    .unwrap();
}

async fn quiet(child: &mut Process) {
    assert!(
        timeout(Duration::from_secs(6), async {
            while let Some(line) = child.lines.recv().await {
                assert!(!line.contains("SECRET"), "{line}");
                assert!(
                    !line.contains("Servers ready") && !line.contains("Reload rejected"),
                    "{line}"
                );
            }
            panic!("process exited unexpectedly");
        })
        .await
        .is_err()
    );
}

fn write_memory_config(
    path: &Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    url: &str,
    interval: &str,
) -> serde_json::Value {
    let mut value = write_config(path, address, target, url, interval);
    value.as_array_mut().unwrap().remove(0);
    value[0]["rules"][0].as_object_mut().unwrap().remove("path");
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&value).unwrap(),
    )
    .unwrap();
    value
}

#[tokio::test]
async fn memory_sources_bootstrap_once_reuse_on_reload_and_require_network_after_restart() {
    memory::startup().await
}

#[tokio::test]
async fn memory_refresh_replaces_rules_and_retains_them_on_unchanged_or_invalid_downloads() {
    memory::refresh().await
}

#[tokio::test]
async fn memory_refresh_survives_activation_failure_and_recovers_without_download() {
    memory::recover().await
}

#[tokio::test]
async fn generated_cache_paths_allow_restart_during_an_origin_outage() {
    cache::generated().await
}

#[tokio::test]
async fn cache_save_failures_do_not_block_startup_refresh_or_reload() {
    cache::save_failure().await
}

#[tokio::test]
async fn lost_cache_lease_does_not_block_memory_updates_or_touch_replacement_files() {
    cache::lost_lease().await
}

#[tokio::test]
async fn offline_checks_never_download_and_runtime_refetches_invalid_caches() {
    cache::offline().await
}

#[tokio::test]
async fn config_edits_during_bootstrap_survive_watch_rebuilds() {
    bootstrap::edits().await
}

#[tokio::test]
async fn startup_creates_nested_caches_before_listeners_and_holds_the_lease() {
    bootstrap::nested().await
}

#[tokio::test]
async fn restrictive_umasks_require_explicit_cache_directory_setup() {
    bootstrap::restrictive().await
}

#[tokio::test]
async fn bootstrap_keeps_completed_files_without_activating_a_failed_candidate() {
    bootstrap::completed().await
}

#[tokio::test]
async fn bootstrap_uses_inline_proxy_and_never_falls_back_to_direct() {
    routes::inline().await
}

#[tokio::test]
async fn unsupported_bootstrap_routes_only_fail_when_caches_are_missing() {
    routes::unsupported().await
}

#[tokio::test]
async fn reload_bootstrap_failure_retains_active_traffic_and_success_activates_once() {
    routes::reload().await
}

#[tokio::test]
async fn refresh_owns_reload_and_retains_noops_failures_and_existing_flows() {
    refresh::retained().await
}

#[tokio::test]
async fn cache_edits_do_not_replace_retained_rules_but_yaml_remains_watched() {
    refresh::edits().await
}

#[tokio::test]
async fn config_edits_cancel_inflight_refresh_without_publishing() {
    refresh::cancel().await
}

#[tokio::test]
async fn cancelled_bootstrap_releases_lease_and_recovers_staging() {
    recovery::staging().await
}

#[tokio::test]
async fn startup_bind_failure_keeps_installed_cache_for_restart() {
    recovery::bind().await
}

#[tokio::test]
async fn post_install_activation_failure_restores_traffic_and_retry_uses_cache() {
    recovery::activation().await
}

#[cfg(feature = "external-network-tests")]
#[tokio::test]
async fn public_https_bootstrap_and_refresh_use_verified_tls() {
    https::verified().await
}

#[path = "remote_rules/memory.rs"]
mod memory;

#[path = "remote_rules/cache.rs"]
mod cache;

#[path = "remote_rules/bootstrap.rs"]
mod bootstrap;

#[path = "remote_rules/routes.rs"]
mod routes;

#[path = "remote_rules/refresh.rs"]
mod refresh;

#[path = "remote_rules/recovery.rs"]
mod recovery;

#[cfg(feature = "external-network-tests")]
#[path = "remote_rules/https.rs"]
mod https;

fn save(path: &Path, value: &serde_json::Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(value).unwrap(),
    )
    .unwrap();
}
fn configure(
    path: &Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &TcpListener,
    interval: &str,
) -> serde_json::Value {
    write_config(
        path,
        address,
        target,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        interval,
    )
}
