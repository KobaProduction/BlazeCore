use super::*;
use serde_json::{Value, json};
#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
mod capture;
mod endpoints;
mod listeners;
mod pools;
#[cfg(unix)]
mod refresh;
mod startup;
mod watches;
fn inbound_document(mut inbound: Value, policy: Value) -> Value {
    inbound["routing"] = json!("fixture");
    json!({
        "version": 1,
        "inbounds": {"fixture": inbound},
        "routing": {"fixture": policy}
    })
}

fn direct_policy(rules: Value) -> Value {
    json!({"rules": rules, "default": {"type": "route", "target": "direct"}})
}

fn socks_document(address: impl ToString) -> Value {
    inbound_document(
        json!({"listen": address.to_string(), "protocol": {"type": "socks"}}),
        direct_policy(json!([])),
    )
}

#[tokio::test]
async fn ntp_initial_sync_precedes_deferred_certificate_binds() {
    const CHILD: &str = "BLAZECORE_NTP_DEFERRED_BIND_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "process::tests::ntp_initial_sync_precedes_deferred_certificate_binds",
            CHILD,
            "1",
        );
        return;
    }
    startup::deferred_binds().await;
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn cancelled_listener_stop_can_be_resumed() {
    startup::cancelled_stop().await;
}

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
#[tokio::test]
async fn managed_capture_partial_reload_reuses_attachment_and_joins_workers() {
    tokio::time::timeout(Duration::from_secs(5), capture::reload())
        .await
        .expect("managed capture reload did not finish");
}

#[cfg(unix)]
#[tokio::test]
async fn network_reconciliation_does_not_cancel_inflight_refresh() {
    tokio::time::timeout(Duration::from_secs(10), refresh::reconcile())
        .await
        .unwrap();
}

async fn load_validated(
    paths: &[String],
    discovered: &mut DiscoverDependencies<'_>,
) -> io::Result<ValidatedConfigs> {
    let configs = config::load_config_files(paths).await?;
    validate_configs(
        paths,
        configs,
        discovered,
        WorkerCount::STANDALONE,
        &Dialer::Native,
    )
    .await
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_reload_retains_a_lost_lease_without_reacquiring_it() {
    for replace_root in [false, true] {
        refresh::lost_lease(replace_root).await;
    }
}

#[tokio::test]
async fn validation_errors_preserve_io_kind_and_file_context() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let missing = directory.path().join("missing.pem");
    let document = json!({
        "version": 1,
        "certificates": {"missing": {"type": "pem", "path": missing}}
    });
    std::fs::write(&path, document.to_string()).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];

    let Err(error) = load_validated(&paths, &mut |_, _, _| {}).await else {
        panic!("missing PEM file must reject");
    };
    check_diagnostic(&paths, error);
}

fn check_diagnostic(paths: &[String], error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let diagnostic = error.to_string();
    assert!(
        diagnostic.contains(&format!("Could not validate config files {paths:?}:")),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("Failed to read PEM file"),
        "{diagnostic}"
    );
}

#[tokio::test]
async fn unchanged_tcp_socket_queues_connections_between_generations() {
    tokio::time::timeout(Duration::from_secs(5), listeners::shared())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_or_cancelled_activation_does_not_admit_candidate_dns_flows() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for shutdown in [false, true] {
            listeners::uncommitted(shutdown).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn activation_discards_candidate_identity_events_but_preserves_reload_events() {
    tokio::time::timeout(Duration::from_secs(5), watches::events())
        .await
        .unwrap();
}

#[tokio::test]
async fn dependencies_are_discovered_before_the_candidate_reads_them() {
    watches::dependencies().await;
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_candidate_and_recovery_watches_exclude_managed_caches() {
    watches::cache().await;
}

#[tokio::test(start_paused = true)]
async fn reload_debounce_includes_candidate_recovery_events() {
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[], tx.clone(), true).unwrap();
    let recovery = watches.recovery_tx.clone();
    let task = tokio::spawn(async move { watches.debounce(&mut changes).await });
    tokio::task::yield_now().await;
    for sender in [tx, recovery] {
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(!task.is_finished());
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    task.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn fake_dns_rejected_reload_keeps_inherited_guards_without_freezing_live_pool() {
    pools::rejected().await;
}

#[tokio::test]
async fn fake_dns_removed_context_rejects_forwarding_and_override_reload_targets() {
    pools::removed().await;
}

#[tokio::test]
async fn rollback_keeps_new_fake_dns_pool_unpublished_until_commit() {
    pools::rollback().await;
}

#[tokio::test]
async fn fake_dns_retained_pools_reject_tun_endpoint_reload_collisions() {
    endpoints::collisions().await;
}

#[tokio::test]
async fn fake_dns_terminal_shutdown_closes_all_registries_after_checkpoint_error() {
    pools::shutdown().await;
}

#[tokio::test]
async fn preparation_preserves_ipv6_scope_ids_and_port_ranges() {
    listeners::scoped().await;
}
