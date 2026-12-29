use std::io::{self, BufRead};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

#[cfg(all(unix, feature = "wireguard"))]
use blazecore_test_support::test_fixture::vless_protocol;
#[cfg(all(unix, feature = "wireguard"))]
use blazecore_test_support::{
    socks5::{Socks5UdpAssociation, SocksDestination},
    wireguard::EchoTargets,
};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::TcpStream;
use tokio::time::timeout;

struct Process {
    child: Child,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
}

#[cfg(all(unix, any(feature = "wireguard", feature = "amneziawg")))]
#[path = "cases/wireguard_support.rs"]
mod wireguard_support;

#[cfg(all(unix, feature = "wireguard"))]
#[path = "cases/process_contract/wireguard_dns.rs"]
mod wireguard_dns;

#[cfg(unix)]
#[path = "cases/process_contract/fake_dns.rs"]
mod fake_dns;

#[cfg(unix)]
#[path = "cases/process_contract/static_hosts.rs"]
mod static_hosts;

#[cfg(unix)]
#[path = "cases/process_contract/rule_sets.rs"]
mod rule_sets;

#[cfg(unix)]
#[path = "cases/process_contract/remote_rules.rs"]
mod remote_rules;

#[cfg(unix)]
#[path = "cases/process_contract/clash_api.rs"]
mod clash_api;

#[path = "cases/process_contract/config_tooling.rs"]
mod config_tooling;

#[path = "cases/process_contract/bittorrent.rs"]
mod bittorrent;

#[path = "cases/process_contract/socks_udp_empty.rs"]
mod socks_udp_empty;

#[path = "cases/process_contract/anti_dpi.rs"]
mod anti_dpi;

#[cfg(target_os = "linux")]
#[path = "cases/process_contract/direct_mss.rs"]
mod direct_mss;

#[path = "cases/process_contract/edge.rs"]
mod edge;

#[path = "cases/process_contract/xhttp_browser.rs"]
mod xhttp_browser;

#[cfg(windows)]
#[path = "cases/process_contract/windows_tun.rs"]
mod windows_tun;

#[cfg(unix)]
#[path = "cases/process_contract/certificates.rs"]
mod certificates;

#[cfg(unix)]
#[path = "cases/process_contract/file_logging.rs"]
mod file_logging;

#[cfg(unix)]
#[path = "cases/process_contract/ntp.rs"]
mod ntp;

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn wireguard_reload_retains_invalid_candidates_rebinds_and_releases_on_exit() {
    wireguard_reload(false).await;
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn wireguard_outer_chain_reload_retains_invalid_candidates_and_releases_on_exit() {
    wireguard_reload(true).await;
}

#[cfg(all(unix, feature = "wireguard"))]
#[test]
fn wireguard_check_validates_outer_udp_without_dns_or_listeners() {
    tunnel_validation::check_outer_udp()
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn wireguard_conflicting_shared_client_reload_retains_live_flows() {
    tunnel_validation::retain_shared_client().await
}

#[cfg(all(unix, feature = "amneziawg"))]
#[tokio::test]
async fn amnezia_profile_reload_replaces_both_tunnel_backends() -> io::Result<()> {
    amnezia_reload::replace_backends().await
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn wireguard_partial_startup_releases_previously_started_endpoint() {
    use serde_json::json;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let second = wireguard_support::server(occupied.local_addr().unwrap().port());
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&json!([
            wireguard_support::server(port),
            second
        ]))
        .unwrap(),
    )
    .unwrap();
    drop(socket);
    let mut child = Process::start(&path, &["--no-reload"]);
    assert_eq!(child.exit().await.code(), Some(1));
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
}

#[test]
fn tendns_generator_uses_only_the_environment_key_and_prints_one_txt_value() {
    generators::tendns()
}

#[test]
fn vless_encryption_generator_prints_only_matched_yaml_credentials() {
    generators::vless()
}

#[test]
fn vless_encryption_rejects_invalid_startup_without_credentials_in_diagnostics() {
    generators::reject_invalid_startup()
}

#[test]
fn vless_wrong_side_credentials_fail_check_and_startup() {
    generators::reject_wrong_side()
}

#[test]
fn reality_mldsa_keygen_outputs_interoperable_seed_and_key() {
    use aws_lc_rs::signature::{self, KeyPair};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("generate-reality-mldsa65-keypair")
        .output()
        .unwrap();
    assert!(output.status.success());
    let values: serde_yaml::Value = serde_yaml::from_slice(&output.stdout).unwrap();
    let seed = URL_SAFE_NO_PAD
        .decode(values["mldsa65_seed"].as_str().unwrap())
        .unwrap();
    let verify = URL_SAFE_NO_PAD
        .decode(values["mldsa65_verify"].as_str().unwrap())
        .unwrap();
    assert_eq!(seed.len(), 32);
    assert_eq!(verify.len(), 1952);
    let signing = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_65_SIGNING, &seed).unwrap();
    assert_eq!(signing.public_key().as_ref(), verify);
}

#[path = "cases/process_contract/child.rs"]
mod child;

impl Drop for Process {
    fn drop(&mut self) {
        self.stop(std::env::var_os("BLAZECORE_TEST_GRACEFUL_STOP").is_some());
    }
}

#[cfg(windows)]
#[test]
fn windows_tun_config_check_accepts_a_core_owned_device() {
    device_failures::windows_check()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn coverage_process_graceful_stop() {
    device_failures::coverage_stop().await
}

fn available_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

#[cfg(unix)]
fn reserve_address() -> (std::net::TcpListener, SocketAddr) {
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    (listener, address)
}

#[cfg(unix)]
#[tokio::test]
async fn tun_worker_failure_exits_nonzero_and_releases_other_listeners() {
    device_failures::tun_worker().await
}

#[cfg(unix)]
fn forward(address: SocketAddr, target: SocketAddr) -> String {
    format!(
        include_str!("cases/process_contract/templates/process/forward.json.in"),
        target = target,
        address = address
    )
}

#[cfg(unix)]
async fn roundtrip(stream: &mut TcpStream) {
    timeout(Duration::from_secs(2), async {
        stream.write_all(b"still serving").await.unwrap();
        let mut response = [0; 13];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"still serving");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn handshake_chains_expand_groups_and_load_certificates() {
    validation::handshake_chains().await
}

#[test]
fn check_rejects_invalid_protocol_constructor_settings() {
    invalid_protocols::reject_constructor()
}

#[test]
fn startup_rejects_invalid_server_protocols_without_panics_or_credentials() {
    invalid_protocols::reject_server()
}

#[tokio::test]
async fn check_alias_and_validation_exit_codes() {
    validation::aliases().await
}

#[test]
fn version_commands_report_embedded_build_metadata() {
    let directory = tempfile::tempdir().unwrap();
    let short = format!("BlazeCore {}\n", env!("BLAZECORE_VERSION"));
    let long = format!(
        "{short}target: {}\ncompiler: {}\n",
        env!("BLAZECORE_TARGET"),
        env!("BLAZECORE_COMPILER")
    );
    for (argument, expected) in [("-V", &short), ("--version", &long), ("version", &long)] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg(argument)
            .current_dir(directory.path())
            .env("BLAZECORE_RELEASE_TAG", "v0.0.0")
            .env("BLAZECORE_BUILD_REVISION", "not-a-runtime-setting")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(String::from_utf8(output.stdout).unwrap(), *expected);
    }
}

#[tokio::test]
async fn unsupported_quic_allowlists_fail_validation_and_start() {
    validation::quic_allowlists().await
}

#[tokio::test]
async fn initial_partial_bind_failure_exits_and_releases_addresses() {
    validation::partial_bind().await
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_reload_preserves_traffic_and_valid_reload_drains_tcp() {
    traffic_reload::drain_tcp().await
}

#[cfg(unix)]
#[tokio::test]
async fn connection_budget_changes_only_with_accepted_reloads_and_counts_draining_flows() {
    traffic_reload::connection_budget().await
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_interrupts_watcher_debounce() {
    watcher::interrupt_debounce().await
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_completes_pending_file_reload_without_waiting_for_debounce() {
    watcher::sighup().await
}

#[cfg(unix)]
#[tokio::test]
async fn atomic_replace_keeps_serving_through_debounce() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let valid = forward(address, echo.local_addr());
    std::fs::write(&path, &valid).unwrap();
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    let replacement = directory.path().join("replacement.json");
    std::fs::write(&replacement, &valid).unwrap();
    std::fs::rename(replacement, &path).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGINT);
    assert_eq!(child.exit().await.code(), Some(0));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn hard_link_updates_trigger_reload() {
    watcher::hard_links().await
}

#[cfg(unix)]
#[tokio::test]
async fn quic_reload_readiness_excludes_retired_sockets() {
    reload_failure::quic_readiness().await
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_targets_remain_watched_after_retargeting() {
    watcher::symlinks().await
}

#[cfg(unix)]
#[tokio::test]
async fn config_watch_directories_need_only_traverse_permission() {
    watcher::traverse_only().await
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_interrupts_dns_preparation_without_retiring_listeners() {
    reload_failure::interrupt_dns().await
}

#[cfg(unix)]
#[tokio::test]
async fn replacement_bind_failure_retains_service_and_allows_subsequent_reload() {
    reload_failure::replacement_bind().await
}

#[cfg(unix)]
#[tokio::test]
async fn partial_quic_activation_rolls_back_or_shuts_down_without_leaking_listeners() {
    reload_failure::partial_quic().await
}

#[cfg(unix)]
#[tokio::test]
async fn descriptor_tun_can_restart_after_failed_activation_and_releases_on_exit() {
    check_descriptor_tun_reload(true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn candidate_only_tun_descriptor_survives_rejected_reload() {
    check_descriptor_tun_reload(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rollback_failure_is_reported_and_partial_services_are_stopped() {
    descriptor_reload::rollback_failure().await
}

#[cfg(all(unix, feature = "wireguard"))]
#[path = "cases/process_contract/tunnel_validation.rs"]
mod tunnel_validation;

#[cfg(all(unix, feature = "amneziawg"))]
#[path = "cases/process_contract/amnezia_reload.rs"]
mod amnezia_reload;

#[cfg(all(unix, feature = "wireguard"))]
#[path = "cases/process_contract/tunnel_rotation.rs"]
mod tunnel_rotation;
#[cfg(all(unix, feature = "wireguard"))]
use tunnel_rotation::wireguard_reload;

#[path = "cases/process_contract/generators.rs"]
mod generators;

#[path = "cases/process_contract/device_failures.rs"]
mod device_failures;

#[path = "cases/process_contract/invalid_protocols.rs"]
mod invalid_protocols;

#[path = "cases/process_contract/validation.rs"]
mod validation;

#[cfg(unix)]
#[path = "cases/process_contract/traffic_reload.rs"]
mod traffic_reload;

#[cfg(unix)]
#[path = "cases/process_contract/watcher.rs"]
mod watcher;

#[cfg(unix)]
#[path = "cases/process_contract/reload_failure.rs"]
mod reload_failure;

#[cfg(unix)]
#[path = "cases/process_contract/descriptor_reload.rs"]
mod descriptor_reload;
#[cfg(unix)]
use descriptor_reload::check_descriptor_tun_reload;
