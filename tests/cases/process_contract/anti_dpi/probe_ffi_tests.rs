use std::{
    ffi::{CStr, c_char, c_void},
    net::{Ipv6Addr, SocketAddr},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, oneshot},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::{
    DISCOVERY_SSRC, DISCOVERY_TRAFFIC, EXPECTED_BODY_PREFIX, PROTECTED, QUIET_WINDOW,
    assert_single_discovery_quiet, forward_control, notify_probe_done, serve_gateway_event,
    serve_https_body_prefix, serve_probe, serve_single_discovery, start_proxy, tls_pair,
};

#[path = "probe_ffi_tests/worker.rs"]
mod worker;
use worker::*;
fn local_socks_route(socks: SocketAddr, origin: SocketAddr) -> Value {
    json!({
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [
            {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
             "override_address": origin},
            {"conditions": {"any_destination": true}, "action": "block"},
        ],
    })
}

fn https_request(socks: SocketAddr, origin: SocketAddr, ca: String) -> Value {
    json!({
        "schema_version": 1,
        "socks": socks,
        "timeout_ms": 8_000,
        "probe": {
            "kind": "http",
            "transport": "https",
            "target": format!("https://{PROTECTED}:{}/test?phase=anti-dpi", origin.port()),
            "get_body": true,
            "ca_pem": ca,
            "expected_body_prefix": EXPECTED_BODY_PREFIX,
        },
    })
}

async fn assert_preflight_is_local(worker: &mpsc::Sender<ProbeJob>, request: &Value) {
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut precancel = request.clone();
    precancel["socks"] = json!(trap.local_addr().unwrap());
    let mut invalid_schema = precancel.clone();
    invalid_schema["schema_version"] = json!(2);
    let mut invalid_ca = precancel.clone();
    invalid_ca["probe"]["ca_pem"] =
        json!("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n");

    for (input, cancel, expected) in [
        (&invalid_schema, None, 1),
        (&invalid_ca, None, 1),
        (&precancel, Some(Arc::new(AtomicBool::new(true))), 2),
    ] {
        check_preflight(worker, input, cancel, expected).await;
    }
    assert_socks_idle(&trap).await;
}

async fn assert_success(
    worker: &mpsc::Sender<ProbeJob>,
    origin: &TcpListener,
    tls: &TlsAcceptor,
    request: &Value,
) {
    let done = Notify::new();
    let (result, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(submit(worker, request, None), &done),
            serve_https_body_prefix(origin, tls, &done),
        )
    })
    .await
    .expect("the C ABI HTTPS GET did not finish");
    let result = result.unwrap();
    assert_eq!(result.status, 0);
    let report = result.report.unwrap();
    assert_eq!(report["transport"], "https");
    assert_eq!(report.as_object().unwrap().len(), 2);
    assert_https_sample(&report["sample"]);
    assert!(!report.to_string().contains(EXPECTED_BODY_PREFIX));
}

fn assert_https_sample(sample: &Value) {
    assert_eq!(sample["status"], 200);
    assert_eq!(sample["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert!(sample["error"].is_null());
    assert!(sample.get("failed_phase").is_none());
    assert!(sample.get("failure_reason").is_none());
    let traffic = &sample["socks_traffic"];
    assert!(traffic["tcp_sent_bytes"].as_u64().unwrap() > 0);
    assert!(traffic["tcp_received_bytes"].as_u64().unwrap() > 0);
    assert_eq!(traffic["udp_sent_bytes"], 0);
    assert_eq!(traffic["udp_received_bytes"], 0);
}

async fn accept_held_https_request(
    origin: &TcpListener,
    tls: &TlsAcceptor,
) -> TlsStream<TcpStream> {
    let (socket, _) = origin.accept().await.unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, "GET /test?phase=anti-dpi HTTP/1.1\r\n");
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return stream.into_inner();
        }
    }
}

async fn assert_cancel_closes_peer(
    worker: &mpsc::Sender<ProbeJob>,
    origin: &TcpListener,
    tls: &TlsAcceptor,
    request: &Value,
) {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut result = submit(worker, request, Some(Arc::clone(&cancel)));
    let held = timeout(Duration::from_secs(5), async {
        tokio::select! {
            _held = accept_held_https_request(origin, tls) => _held,
            _ = &mut result => panic!("the probe returned before the origin received its GET"),
        }
    })
    .await
    .expect("the origin did not receive the C ABI probe request");

    cancel.store(true, Ordering::Release);
    assert_peer_eof(result, held).await;
}

async fn assert_peer_eof(result: oneshot::Receiver<ProbeOutcome>, mut held: TlsStream<TcpStream>) {
    let (result, bytes_before_eof) = timeout(Duration::from_secs(3), async {
        let mut trailing = Vec::new();
        let mut peer = held.get_mut().0.take(1024);
        tokio::join!(result, peer.read_to_end(&mut trailing))
    })
    .await
    .expect("the cancelled probe must return and close the origin TCP socket");
    let result = result.unwrap();
    assert_eq!(result.status, 2);
    assert!(result.report.is_none());
    // A close notification is allowed, but the raw origin TCP stream must reach EOF.
    assert!(bytes_before_eof.unwrap() < 1024);
}

#[tokio::test]
async fn anti_dpi_c_abi_probe_get_can_cancel_and_run_again() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (_, tls, ca) = tls_pair();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let (_directory, _process) = start_proxy(
        json!([local_socks_route(socks, origin_addr)]),
        [reservation],
    )
    .await;

    let request = https_request(socks, origin_addr, ca);
    let (jobs, worker) = start_probe_worker();
    run_cancellation_cycle(&jobs, &origin, &tls, &request).await;

    drop(jobs);
    worker.join().unwrap();
}

async fn run_cancellation_cycle(
    jobs: &mpsc::Sender<ProbeJob>,
    origin: &tokio::net::TcpListener,
    tls: &tokio_rustls::TlsAcceptor,
    request: &serde_json::Value,
) {
    assert_preflight_is_local(jobs, request).await;
    assert_success(jobs, origin, tls, request).await;
    assert_cancel_closes_peer(jobs, origin, tls, request).await;
    assert_success(jobs, origin, tls, request).await;
    assert!(timeout(QUIET_WINDOW, origin.accept()).await.is_err());
}

#[tokio::test]
async fn anti_dpi_c_abi_probe_comparison_orders_routes_and_cancels_baseline() {
    let origins = local_origins().await;
    let [baseline_origin, strategy_origin] = origins
        .each_ref()
        .map(|origin| origin.local_addr().unwrap());
    let (_, tls, ca) = tls_pair();
    let (_directory, _process, socks) = comparison_proxy(baseline_origin, strategy_origin).await;
    let (jobs, worker) = start_probe_worker();
    let (request, _duplicate, _unstarted) = compare_https(&origins, &tls, ca, socks, &jobs).await;
    compare_discord(&jobs, &origins, &tls, socks, &request).await;
    drop(jobs);
    worker.join().unwrap();
}

async fn local_origins() -> [TcpListener; 2] {
    [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ]
}

async fn comparison_proxy(
    baseline_origin: std::net::SocketAddr,
    strategy_origin: std::net::SocketAddr,
) -> (tempfile::TempDir, super::Process, [SocketAddr; 2]) {
    let reserve = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reservations = [reserve(), reserve()];
    let [baseline_socks, strategy_socks] = reservations
        .each_ref()
        .map(|socks| socks.local_addr().unwrap());
    let (directory, process) = start_proxy(
        json!([
            local_socks_route(baseline_socks, baseline_origin),
            local_socks_route(strategy_socks, strategy_origin),
        ]),
        reservations,
    )
    .await;
    (directory, process, [baseline_socks, strategy_socks])
}

async fn check_preflight(
    worker: &mpsc::Sender<ProbeJob>,
    input: &serde_json::Value,
    cancel: Option<Arc<AtomicBool>>,
    expected: i32,
) {
    let result = timeout(Duration::from_secs(3), submit(worker, input, cancel))
        .await
        .expect("C ABI preflight did not finish promptly")
        .unwrap();
    assert_eq!(result.status, expected);
    assert!(result.report.is_none());
}

#[path = "probe_ffi_tests/comparison.rs"]
mod comparison;
use comparison::*;

async fn assert_socks_idle(trap: &TcpListener) {
    assert!(
        timeout(QUIET_WINDOW, trap.accept()).await.is_err(),
        "an invalid or already cancelled probe connected to SOCKS",
    );
}
