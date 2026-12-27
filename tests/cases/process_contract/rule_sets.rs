use crate::{Process, available_address, reserve_address, roundtrip};
use serde_json::json;
use std::{path::Path, process::Command, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

fn source(path: &Path, blocked: bool) {
    let rules = if blocked {
        json!([{"ip_cidr": ["127.0.0.0/8"]}])
    } else {
        json!([])
    };
    std::fs::write(path, json!({"version": 1, "rules": rules}).to_string()).unwrap();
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

fn check_config(path: &Path, error: Option<&str>) {
    for mode in ["check", "--dry-run"] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args([mode, "-t", "1"])
            .arg(path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), error.is_none(), "{mode}: {stderr}");
        if let Some(error) = error {
            assert!(stderr.contains(error), "{mode}: {stderr}");
        }
    }
}

#[tokio::test]
async fn conditions_preserve_routing_order_and_reject_ambiguous_reloads() {
    routing::conditions().await
}

#[tokio::test]
async fn binary_sources_route_inline_and_named_and_reject_corrupt_reloads() {
    routing::binary().await
}

#[tokio::test]
async fn source_groups_route_socks_udp_names_ips_and_ports_without_dns() {
    routing::udp().await
}

#[tokio::test]
async fn rule_only_reload_rejects_invalid_sources_and_recovers_missing_candidates() {
    recovery::recover().await
}

#[tokio::test]
async fn rule_sources_follow_symlink_retargeting_and_atomic_replacement() {
    recovery::symlinks().await
}

#[tokio::test]
async fn rejected_cyclic_source_recovers_without_a_config_edit() {
    cyclic_source_recovers(false).await;
}

#[tokio::test]
async fn rejected_cyclic_source_with_remote_cache_recovers_without_a_config_edit() {
    cyclic_source_recovers(true).await;
}

#[tokio::test]
async fn inline_sources_reload_and_missing_nested_sources_recover() {
    recovery::nested().await
}

fn save(path: &Path, config: &serde_json::Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
}

#[path = "rule_sets/routing.rs"]
mod routing;

#[path = "rule_sets/recovery.rs"]
mod recovery;
use recovery::cyclic_source_recovers;
