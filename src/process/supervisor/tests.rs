use super::*;
use futures::FutureExt;
use std::{future, time::Duration};
use tokio::sync::oneshot;
fn network_events() -> (mpsc::Sender<()>, mpsc::Receiver<()>, NetworkSession) {
    let (change, changes) = mpsc::channel(1);
    let (reconciled, acknowledgements) = mpsc::channel(1);
    let network = NetworkSession::with_test_events(changes, reconciled);
    (change, acknowledgements, network)
}

#[tokio::test]
async fn reconciliation_keeps_pending_reload_input_open() {
    let (change, mut acknowledgements, mut network) = network_events();
    let (started, mut start) = oneshot::channel();
    let (loaded, input) = oneshot::channel();
    let read = wait_with_reconciliation(pending_config(started, input), &mut network);
    tokio::pin!(read);
    assert!(read.as_mut().now_or_never().is_none());
    start.try_recv().unwrap();

    for _ in 0..2 {
        change.try_send(()).unwrap();
        assert!(read.as_mut().now_or_never().is_none());
        acknowledgements.try_recv().unwrap();
    }

    loaded.send("config").unwrap();
    assert!(matches!(read.await.unwrap(), WaitOutcome::Ready("config")));
}

#[tokio::test(start_paused = true)]
async fn reconciliation_preserves_watch_debounce_deadline() {
    let (change, mut acknowledgements, mut network) = network_events();
    let (watch, mut watches) = mpsc::channel(1);
    let mut config_watches = ConfigWatches::new(&[], watch, true).unwrap();
    let wait = config_watches.debounce(&mut watches);
    let debounce = wait_with_reconciliation(uninterrupted(wait), &mut network);
    tokio::pin!(debounce);
    assert!(debounce.as_mut().now_or_never().is_none());

    let half_delay = super::super::RELOAD_DEBOUNCE / 2;
    tokio::time::advance(half_delay).await;
    change.try_send(()).unwrap();
    assert!(debounce.as_mut().now_or_never().is_none());
    acknowledgements.try_recv().unwrap();

    tokio::time::advance(half_delay + Duration::from_millis(1)).await;
    assert!(matches!(
        debounce.as_mut().now_or_never(),
        Some(Ok(WaitOutcome::Ready(())))
    ));
}

#[tokio::test]
async fn network_recovery_keeps_live_edits_when_disk_config_is_invalid() {
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let path = recovery_document(directory.path());
    let paths = [path.to_string_lossy().into_owned()];
    let (prepared, disk) = edited_config(&paths).await;
    std::fs::write(&path, "{").unwrap();

    let input = ReloadTrigger::NetworkRecovery(2).take_input();
    assert!(!input.reads_files());
    let (recovered, file_source) = read_reload_input(&paths, &prepared, input).await.unwrap();
    assert_eq!(
        serde_json::to_value(&recovered.configs).unwrap(),
        serde_json::to_value(&prepared.accepted_configs).unwrap(),
    );
    assert!(Arc::ptr_eq(
        recovered.source.as_ref().unwrap(),
        prepared.config_source.as_ref().unwrap(),
    ));
    assert!(Arc::ptr_eq(file_source.as_ref().unwrap(), &disk));
}

#[test]
fn runtime_config_edit_preserves_pending_disk_reload_and_candidate_recovery() {
    let (change, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[], change.clone(), true).unwrap();
    let disk_candidate = PathBuf::from("disk-candidate.json");
    let dependency = PathBuf::from("missing-rule-set.json");
    let edited = PathBuf::from("active-rule-set.json");
    discover(&mut watches, &disk_candidate, &dependency);
    change.try_send(()).unwrap();
    watches.recovery_tx.try_send(()).unwrap();

    watches.refresh_for_reload(&mut changes, false);
    watches.activated_edit(std::slice::from_ref(&edited), None);

    changes.try_recv().unwrap();
    watches.recovery_changes.try_recv().unwrap();
    assert_eq!(watches.candidate, [disk_candidate]);
    assert_eq!(watches.recovery, [dependency]);
    assert_eq!(watches.active, [edited]);
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_config_edit_watches_new_file_before_and_after_activation() {
    let directory = tempfile::tempdir().unwrap();
    let dependency = directory.path().join("dependency.pem");
    std::fs::write(&dependency, "original").unwrap();
    let paths = std::slice::from_ref(&dependency);
    let (change, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[], change, false).unwrap();
    reject_edit(&watches, paths, &mut changes).await;

    let replacement = watches.watch_edit(paths, None).unwrap().unwrap();
    std::fs::write(&dependency, "changed during accepted preparation").unwrap();
    wait_for_pending_edit_event(&replacement).await;
    assert!(changes.try_recv().is_err());

    activate_edit(&mut watches, paths, replacement, &mut changes).await;
}

#[cfg(unix)]
async fn wait_for_pending_edit_event(watch: &super::super::ConfigEditWatch) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while watch.events.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reload_work_prefers_shutdown_and_tun_failure_over_ready_input() {
    let failure = || io::Error::other("TUN stopped");
    assert!(matches!(
        reload_work(
            future::ready(()),
            future::ready(()),
            future::ready(failure()),
        )
        .await,
        WaitOutcome::Shutdown
    ));
    assert!(matches!(
        reload_work(
            future::ready(()),
            future::pending(),
            future::ready(failure()),
        )
        .await,
        WaitOutcome::TunFailure(_)
    ));
}
fn discover(watches: &mut ConfigWatches, disk_candidate: &PathBuf, dependency: &PathBuf) {
    watches.discovered(
        std::slice::from_ref(disk_candidate),
        std::slice::from_ref(dependency),
        None,
    );
}
fn recovery_document(directory: &Path) -> PathBuf {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("config.json");

    let document = json!({
        "version": 1,
        "inbounds": {"proxy": {
            "listen": "127.0.0.1:0", "protocol": {"type": "socks"},
            "routing": "allow-all-direct"
        }},
        "management": {"listeners": {"admin": {
            "path": directory.join("admin.sock"),
            "secret": "test-auth-value", "management_api": true
        }}}
    });
    std::fs::write(&path, document.to_string()).unwrap();
    path
}
async fn edited_config(
    paths: &[String],
) -> (PreparedServers, std::sync::Arc<config::ConfigSource>) {
    let mut prepared = super::super::prepare(paths, None).await.unwrap();
    let disk = config::load_config_candidate(paths, true)
        .await
        .unwrap()
        .source
        .unwrap();
    let active = edited(disk.clone()).await;
    prepared.accepted_configs = active.configs;
    prepared.config_source = active.source;
    prepared.file_source = Some(disk.clone());
    (prepared, disk)
}
async fn edited(disk: std::sync::Arc<config::ConfigSource>) -> config::ConfigCandidate {
    use serde_json::json;
    let edit = serde_json::from_value(json!([{
        "op": "set",
        "path": "/settings/anti_dpi_profiles/current",
        "value": {"strategy": "http_host_case", "host_spelling": "HOST"}
    }]))
    .unwrap();
    config::ConfigCandidate::edited(disk, edit).await.unwrap()
}
async fn reject_edit(watches: &ConfigWatches, paths: &[PathBuf], changes: &mut mpsc::Receiver<()>) {
    let rejected = watches.watch_edit(paths, None).unwrap().unwrap();
    std::fs::write(&paths[0], "changed during rejected preparation").unwrap();
    wait_for_pending_edit_event(&rejected).await;
    assert!(changes.try_recv().is_err());
    drop(rejected);
    assert!(changes.try_recv().is_err());
}
async fn activate_edit(
    watches: &mut ConfigWatches,
    paths: &[PathBuf],
    replacement: super::super::ConfigEditWatch,
    changes: &mut mpsc::Receiver<()>,
) {
    watches.activated_edit(paths, Some(replacement));
    tokio::time::timeout(Duration::from_secs(5), changes.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(watches.watch_edit(paths, None).unwrap().is_none());
    std::fs::write(&paths[0], "changed after activation").unwrap();
    tokio::time::timeout(Duration::from_secs(5), changes.recv())
        .await
        .unwrap()
        .unwrap();
}
async fn pending_config(
    started: oneshot::Sender<()>,
    input: oneshot::Receiver<&'static str>,
) -> WaitOutcome<&'static str> {
    uninterrupted(async {
        started.send(()).unwrap();
        input.await.unwrap()
    })
    .await
}
async fn uninterrupted<T>(future: impl Future<Output = T>) -> WaitOutcome<T> {
    reload_work(future, future::pending(), future::pending()).await
}
