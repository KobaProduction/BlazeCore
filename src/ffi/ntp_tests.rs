use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

fn raw_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[track_caller]
fn assert_system_clock(clock: &RuntimeClock) {
    let corrected = clock.unix_seconds().unwrap();
    assert!(corrected.abs_diff(raw_seconds()) <= 1);
}

async fn start_with_clock(
    config: &str,
    shutdown: oneshot::Receiver<()>,
    clock: Arc<RuntimeClock>,
) -> std::io::Result<()> {
    run_with_security(
        config,
        shutdown,
        TunnelSource::ConfiguredFd,
        super::super::selection::SessionSelection::new(),
        Security {
            security: ServerSecurity::new(clock),
            runtime_scope: crate::resources::test_support::new_scope(Default::default()),
            egress: EgressSockets::Standalone,
        },
    )
    .await
}

#[tokio::test]
async fn ntp_ffi_cancellation_errors_abort_and_restart_release_the_clock() {
    const CHILD: &str = "BLAZECORE_FFI_NTP_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ffi::common::ntp_tests::ntp_ffi_cancellation_errors_abort_and_restart_release_the_clock",
            CHILD,
            "1",
        );
        return;
    }
    exercise().await;
}
async fn exercise() {
    let clock = Arc::new(RuntimeClock::default());
    let (_peer, tun) = UnixDatagram::pair().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut document = ntp_document(&tun, &socket);
    let config = document.to_string();
    let request = cancel(&config, &clock, &socket).await;
    let requests = Arc::new(AtomicUsize::new(0));
    let responder = tokio::spawn(respond(socket, request, requests.clone()));
    invalid(&document, &clock, &requests).await;
    for abort in [false, true] {
        restart(config.clone(), &clock, abort).await;
    }
    disabled(&mut document, &clock).await;
    responder.abort();
    let _ = responder.await;
}
fn ntp_document(tun: &UnixDatagram, socket: &UdpSocket) -> serde_json::Value {
    serde_json::json!({
        "version":1,
        "inbounds":{"device":{"tun":{"device_fd":tun.as_raw_fd()},"routing":"main"}},
        "routing":{"main":{"default":{"type":"route","target":"direct"}}},
        "settings":{"ntp":{"server":socket.local_addr().unwrap(),"timeout_secs":30}}
    })
}
async fn cancel(config: &str, clock: &Arc<RuntimeClock>, socket: &UdpSocket) -> [u8; 48] {
    let (shutdown, receiver) = oneshot::channel();
    let source = config.to_owned();
    let active_clock = clock.clone();
    let task = tokio::spawn(async move { start_with_clock(&source, receiver, active_clock).await });
    let mut request = [0; 48];
    timeout(Duration::from_secs(3), socket.recv_from(&mut request))
        .await
        .unwrap()
        .unwrap();
    shutdown.send(()).unwrap();
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_system_clock(clock);
    request
}
async fn respond(socket: UdpSocket, mut request: [u8; 48], count: Arc<AtomicUsize>) {
    loop {
        let (_, peer) = socket.recv_from(&mut request).await.unwrap();
        count.fetch_add(1, Ordering::Relaxed);
        let mut response = [0; 48];
        response[0] = 0x24;
        response[1] = 1;
        response[3] = (-20i8) as u8;
        response[24..32].copy_from_slice(&request[40..48]);
        let timestamp = u64::from_be_bytes(request[40..48].try_into().unwrap())
            .wrapping_add(600u64 << 32)
            .to_be_bytes();
        response[32..40].copy_from_slice(&timestamp);
        response[40..48].copy_from_slice(&timestamp);
        socket.send_to(&response, peer).await.unwrap();
    }
}
async fn invalid(document: &serde_json::Value, clock: &Arc<RuntimeClock>, requests: &AtomicUsize) {
    let directory = tempfile::tempdir().unwrap();
    let mut invalid = document.clone();
    invalid["inbounds"]["socket"] = serde_json::json!({
        "path":directory.path().join("missing/listener.sock"),
        "protocol":{"type":"http"},"routing":"main"
    });
    let invalid = invalid.to_string();
    let (_shutdown, receiver) = oneshot::channel();
    assert!(
        start_with_clock(&invalid, receiver, clock.clone())
            .await
            .is_err()
    );
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    assert_system_clock(clock);
}
async fn restart(config: String, clock: &Arc<RuntimeClock>, abort: bool) {
    let (shutdown, receiver) = oneshot::channel();
    let source = config;
    let active_clock = clock.clone();
    let task = tokio::spawn(async move { start_with_clock(&source, receiver, active_clock).await });
    wait_for_offset(clock).await;
    if abort {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    } else {
        shutdown.send(()).unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    assert_system_clock(clock);
}
async fn wait_for_offset(clock: &RuntimeClock) {
    timeout(Duration::from_secs(3), async {
        while clock.unix_seconds().unwrap().abs_diff(raw_seconds() + 600) > 2 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
async fn disabled(document: &mut serde_json::Value, clock: &Arc<RuntimeClock>) {
    document.as_object_mut().unwrap().remove("settings");
    let disabled = document.to_string();
    let (shutdown, receiver) = oneshot::channel();
    let disabled_clock = clock.clone();
    let task =
        tokio::spawn(async move { start_with_clock(&disabled, receiver, disabled_clock).await });
    sleep(Duration::from_millis(50)).await;
    assert_system_clock(clock);
    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}
