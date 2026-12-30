#[cfg(unix)]
#[tokio::test]
async fn attached_mobile_tun_rejects_conflicting_json_device_settings() {
    for (field, value) in [
        ("device_fd", serde_json::json!(42)),
        ("packet_information", serde_json::json!(true)),
        ("segmentation_offload", serde_json::json!(true)),
    ] {
        let document = attached(field, value);
        let config = crate::config::load_config_str(&document.to_string()).unwrap();
        let result = crate::config::compile_configs_with_attached_tun(config).await;
        assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
    }
}
use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::time::{Duration, Instant};
fn attached(field: &str, value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "inbounds": {
            "mobile": {
                "tun": {"device_name": "Attached", (field): value},
                "routing": "main"
            }
        },
        "routing": {
            "main": {"rules": [], "default": {"type": "route", "target": "direct"}}
        }
    })
}
fn removed(tun: &UnixDatagram, occupied: &std::net::TcpListener) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "inbounds": {
            "mobile": {"tun": {"device_fd": tun.as_raw_fd()}, "routing": "main"},
            "occupied": {
                "listen": occupied.local_addr().unwrap().to_string(),
                "protocol": {"type": "socks"},
                "routing": "main"
            }
        },
        "routing": {
            "main": {"rules": [], "default": {"type": "route", "target": "direct"}}
        },
        "groups": {
            "removed": {"type": "fallback", "client_chains": ["direct"]}
        }
    })
}
#[tokio::test]
async fn removed_fallback_configuration_is_rejected_before_resources_open() {
    let (_wire, tun) = UnixDatagram::pair().unwrap();
    let flags = unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) };
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = removed(&tun, &occupied);
    for check in [
        None,
        Some(serde_json::json!({
            "url": "http://probe.invalid/", "interval_secs": 30
        })),
    ] {
        if let Some(check) = check {
            config["groups"]["removed"]["health_check"] = check;
        }
        reject_removed(&config, &tun, flags).await;
    }
}
async fn reject_removed(config: &serde_json::Value, tun: &UnixDatagram, flags: i32) {
    let (_shutdown, shutdown) = oneshot::channel();
    let error = start_from_config(&config.to_string(), shutdown)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("invalid_config_field at /groups/removed"),
        "{error}"
    );
    assert_eq!(
        unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFL) },
        flags
    );
}
#[tokio::test]
async fn url_test_configuration_is_rejected_without_a_process_supervisor() {
    let config = r#"{
            "version": 1,
            "groups": {
                "automatic": {
                    "type": "url-test",
                    "url": "http://probe.invalid/",
                    "client_chains": ["direct"]
                }
            }
        }"#;
    let (_shutdown, shutdown) = oneshot::channel();
    let error = start_from_config(config, shutdown).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("automatic probe groups"));
}

#[test]
fn lifecycle_requires_a_non_runtime_thread() {
    assert!(is_lifecycle_thread());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        assert!(!is_lifecycle_thread());
        assert!(ServiceStart::acquire().is_none());
        assert!(!stop_service());
    });
    assert!(is_lifecycle_thread());
}

#[test]
fn session_handles_fail_closed_at_exhaustion() {
    const NAME: &str = "ffi::common::tests::session_handles_fail_closed_at_exhaustion";
    const CHILD: &str = "BLAZECORE_FFI_HANDLE_EXHAUSTION";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    NEXT_SESSION.store(std::ffi::c_long::MAX as u64 - 1, Ordering::Relaxed);
    let start = ServiceStart::acquire().unwrap();
    assert_eq!(start.id(), std::ffi::c_long::MAX - 1);
    drop(start);
    assert!(ServiceStart::acquire().is_none());
    assert!(ServiceStart::acquire().is_none());
}

pub(super) fn start_test_service(
    config: String,
    protector: Arc<dyn crate::tun::SocketProtector>,
) -> (Arc<AtomicBool>, tokio::task::AbortHandle, EgressSockets) {
    ServiceStart::acquire()
        .unwrap()
        .start(config, TunnelSource::ConfiguredFd, protector, None)
        .unwrap();
    let service = TUN_SERVICE.get().unwrap().lock();
    let handle = service.as_ref().unwrap();
    (
        handle.running.clone(),
        handle.task.abort_handle(),
        handle.egress.clone(),
    )
}

pub(super) fn protect_test_socket(egress: &EgressSockets) -> std::io::Result<()> {
    egress
        .udp_bound(false, None, Some("127.0.0.1:0".parse().unwrap()), None)
        .map(drop)
}

fn assert_no_socket_protector(egress: &EgressSockets) {
    assert_eq!(
        protect_test_socket(egress).unwrap_err().kind(),
        std::io::ErrorKind::NotConnected,
    );
}

#[test]
fn timed_out_service_cannot_clear_replacement_socket_protector() {
    if std::env::var_os("BLAZECORE_FFI_RESTART_TEST_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ffi::common::tests::timed_out_service_cannot_clear_replacement_socket_protector",
            "BLAZECORE_FFI_RESTART_TEST_CHILD",
            "1",
        );
        return;
    }
    let (_old_peer, old_fd) = UnixDatagram::pair().unwrap();
    let (_new_peer, new_fd) = UnixDatagram::pair().unwrap();
    let (old_task, release_tx) = stop_blocked(&old_fd);
    replace(&new_fd, old_task, release_tx);
    check_failed();
}
fn stop_blocked(old_fd: &UnixDatagram) -> (tokio::task::AbortHandle, mpsc::Sender<()>) {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let old_protector = blocked(entered_tx, release_rx);
    let old_config = quic_config(old_fd);
    let (old_running, old_task, old_egress) = start_test_service(old_config, old_protector);
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    stop_service();
    assert!(started.elapsed() >= Duration::from_secs(9));
    assert!(!old_running.load(Ordering::SeqCst));
    assert!(!is_service_running());
    assert_no_socket_protector(&old_egress);
    (old_task, release_tx)
}
fn blocked(
    entered_tx: mpsc::Sender<()>,
    release_rx: mpsc::Receiver<()>,
) -> Arc<dyn crate::tun::SocketProtector> {
    let release_rx = parking_lot::Mutex::new(release_rx);
    Arc::new(crate::tun::FnSocketProtector::new(move |_| {
        entered_tx.send(()).unwrap();
        release_rx
            .lock()
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
        Ok(())
    }))
}
fn quic_config(old_fd: &UnixDatagram) -> String {
    serde_json::json!({
        "version": 1,
        "inbounds": {
            "mobile": {"tun": {"device_fd": old_fd.as_raw_fd()}, "routing": "main"}
        },
        "outbounds": {
            "socks": {
                "server": "127.0.0.1:9",
                "transport": "quic",
                "quic_settings": {"verify": false},
                "protocol": {"type": "socks"}
            }
        },
        "routing": {
            "main": {"rules": [], "default": {"type": "route", "target": "socks"}}
        }
    })
    .to_string()
}
fn replace(
    new_fd: &UnixDatagram,
    old_task: tokio::task::AbortHandle,
    release_tx: mpsc::Sender<()>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let callback_calls = calls.clone();
    let protector = Arc::new(crate::tun::FnSocketProtector::new(move |_| {
        callback_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let config = direct_config(new_fd);
    let (new_running, _, new_egress) = start_test_service(config, protector);
    protect_test_socket(&new_egress).unwrap();
    release_tx.send(()).unwrap();
    wait_for_stop(old_task);
    assert_replacement(new_egress, new_running, calls);
}
fn direct_config(new_fd: &UnixDatagram) -> String {
    serde_json::json!({
        "version": 1,
        "inbounds": {
            "mobile": {"tun": {"device_fd": new_fd.as_raw_fd()}, "routing": "main"}
        },
        "routing": {
            "main": {"rules": [], "default": {"type": "route", "target": "direct"}}
        }
    })
    .to_string()
}
fn wait_for_stop(old_task: tokio::task::AbortHandle) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !old_task.is_finished() {
        assert!(
            Instant::now() < deadline,
            "old service did not finish after release"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn assert_replacement(
    new_egress: EgressSockets,
    new_running: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
) {
    let protection = protect_test_socket(&new_egress);
    let replacement_running = is_service_running();
    stop_service();
    assert!(replacement_running);
    assert!(
        protection.is_ok(),
        "old cleanup removed the replacement protector: {protection:?}"
    );
    assert!(calls.load(Ordering::SeqCst) >= 2);
    assert!(!new_running.load(Ordering::SeqCst));
    assert_no_socket_protector(&new_egress);
}
fn check_failed() {
    let (failed_running, _, failed_egress) = start_test_service(
        r#"{"version":1}"#.into(),
        Arc::new(crate::tun::NoOpSocketProtector),
    );
    let handle = TUN_SERVICE.get().unwrap().lock().take().unwrap();
    assert!(handle.runtime.block_on(handle.task).unwrap().is_err());
    assert!(!failed_running.load(Ordering::SeqCst));
    assert_no_socket_protector(&failed_egress);
}
