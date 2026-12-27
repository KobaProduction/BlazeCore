use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Method;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;

use super::discord::{voice_ip_discovery_request, voice_ip_discovery_response};
use super::{
    ORDINARY, PROTECTED, Process, RESPONSE, check_tcp_exchange, quinn_initial, relay_tls_record,
    replace_config, request_https, serve_https, socks_connection, tls_pair_with_options,
    tls_pair_with_version,
};

pub(super) const SECRET: &str = "anti-dpi-notes-test";
const TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: \tprotected.test \t\r\n\r\n";
const PREPARED: &[u8] = b"GET / HTTP/1.1\r\nHost:protected.test\r\n\r\n";

fn profile_routes(
    proxy: SocketAddr,
    http_origin: SocketAddr,
    udp_origin: SocketAddr,
) -> [Value; 2] {
    [
        json!({"global_settings": {"anti_dpi_profiles": {
            "http": {
                "strategy": "tcp_pipeline",
                "prepare": {"strategy": "http_host_case", "trim_host_ows": true},
                "tcp_write_split": {"first_write_bytes": 5},
            },
            "quic": {"strategy": "quic_initial_repeat"},
        }}}),
        json!({
            "address": proxy,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                {"conditions": {"network": "tcp"}, "anti_dpi": "http", "override_address": http_origin},
                {"conditions": {"network": "udp"}, "anti_dpi": "quic", "override_address": udp_origin},
            ],
        }),
    ]
}

async fn keep_tcp_exchange_live(proxy: SocketAddr, origin: &TcpListener) -> (TcpStream, TcpStream) {
    timeout(TIMEOUT, async {
        let client = async {
            let mut stream = socks_connection(proxy, PROTECTED).await;
            stream.write_all(REQUEST).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'!');
            stream
        };
        let server = serve_prepared(origin);
        tokio::join!(client, server)
    })
    .await
    .expect("HTTP exchange through the TCP pipeline timed out")
}

async fn keep_udp_exchange_live(
    proxy: SocketAddr,
    origin: &UdpSocket,
    repeats_initial: bool,
) -> (Socks5UdpAssociation, SocketAddr) {
    let association = open_association(proxy).await;
    let packet = quinn_initial().await;
    let send = association.send_to_with_timeout(
        SocksDestination::Ip(origin.local_addr().unwrap()),
        &packet,
        TIMEOUT,
    );
    let receive = receive_quic(origin, &packet, repeats_initial);
    let (reply, peer) = timeout(TIMEOUT, async { tokio::join!(send, receive) })
        .await
        .expect("the expected QUIC Initial exchange did not complete");
    assert_eq!(reply.unwrap(), b"accepted");
    (association, peer)
}

async fn controller_request(
    controller: SocketAddr,
    method: Method,
    path: &str,
    authenticated: bool,
) -> (hyper::StatusCode, Bytes) {
    timeout(
        TIMEOUT,
        send_controller_request(controller, method, path, authenticated),
    )
    .await
    .expect("the local connection controller did not respond")
}

pub(super) async fn connections_snapshot(controller: SocketAddr) -> Value {
    let (status, bytes) = controller_request(controller, Method::GET, "/connections", true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) async fn connections_snapshot_after_close(controller: SocketAddr) -> Value {
    wait_for_connections_snapshot(controller, |snapshot| {
        snapshot["connections"].as_array().unwrap().is_empty()
    })
    .await
    .expect("the connection rows were not removed after close")
}

async fn wait_for_connections_snapshot(
    controller: SocketAddr,
    ready: impl Fn(&Value) -> bool,
) -> Result<Value, tokio::time::error::Elapsed> {
    timeout(TIMEOUT, async {
        loop {
            let snapshot = connections_snapshot(controller).await;
            if ready(&snapshot) {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

pub(super) async fn anti_dpi_rejection_totals(controller: SocketAddr) -> Option<Value> {
    connections_snapshot(controller)
        .await
        .as_object_mut()
        .unwrap()
        .remove("blazecoreAntiDpiRejects")
}

#[tokio::test]
async fn anti_dpi_connection_notes_are_opt_in_and_describe_execution() {
    udp::report_notes().await
}

#[tokio::test]
async fn anti_dpi_connections_report_udp_repeats_before_and_after_flow_close() {
    udp::report_repeats().await
}

#[tokio::test]
async fn anti_dpi_tls_record_headers_are_excluded_from_logical_upload() {
    tls::logical_upload().await
}

#[tokio::test]
async fn anti_dpi_coalesces_fragmented_tls_client_hello_and_preserves_trusted_https() {
    tls::coalesce().await
}

#[tokio::test]
async fn anti_dpi_short_tcp_half_close_reports_unreached_write_boundary() {
    boundaries::report_skipped().await
}

#[tokio::test]
async fn anti_dpi_connections_report_tcp_write_boundaries_before_and_after_flow_close() {
    boundaries::report_boundaries().await
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn anti_dpi_sigterm_closes_active_profiled_tcp_and_udp() {
    assert_profiled_shutdown(|process| process.signal(libc::SIGTERM)).await;
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a Windows console session and private process job"]
async fn anti_dpi_ctrl_c_closes_active_profiled_tcp_and_udp() {
    super::windows_console::run_worker().await;
}

#[cfg(any(target_os = "linux", windows))]
pub(super) async fn assert_profiled_shutdown(signal: impl FnOnce(&mut Process)) {
    let http_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy, mut process, _directory) = start_shutdown_case(&http_origin, &udp_origin).await;

    let ((mut client, mut upstream), (mut udp, peer)) = tokio::join!(
        keep_tcp_exchange_live(proxy, &http_origin),
        keep_udp_exchange_live(proxy, &udp_origin, true),
    );
    let relay = udp.relay_addr();
    // The local origin sees the loopback address of the wildcard-bound egress socket.
    let outbound = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, peer.port()));
    assert_sockets_open(proxy, relay, outbound).await;

    signal(&mut process);
    assert_eq!(process.exit().await.code(), Some(0));
    assert_peers_closed(&mut client, &mut upstream, &mut udp).await;
    assert_sockets_released(proxy, relay, outbound).await;
}

pub(super) async fn rules_snapshot(controller: SocketAddr) -> Bytes {
    let (status, bytes) = controller_request(controller, Method::GET, "/rules", true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    bytes
}

pub(super) fn configured_anti_dpi_plans(bytes: &[u8]) -> Vec<Option<Value>> {
    configured_rule_metadata(bytes, "anti_dpi")
}

fn configured_rule_metadata(bytes: &[u8], field: &str) -> Vec<Option<Value>> {
    let snapshot: Value = serde_json::from_slice(bytes).unwrap();
    snapshot["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| {
            let metadata = rule["blazecore"].as_object().unwrap();
            metadata.get(field).cloned()
        })
        .collect()
}

pub(super) fn configured_anti_dpi_plans_without_udp_repeats(bytes: &[u8]) -> Vec<Option<Value>> {
    let mut plans = configured_anti_dpi_plans(bytes);
    for plan in plans.iter_mut().flatten() {
        plan.as_object_mut().unwrap().remove("udp_repeats");
    }
    plans
}

#[tokio::test]
async fn anti_dpi_named_direct_selects_tcp_profiles_by_validated_protocol() {
    protocols::select_profile().await
}

async fn assert_tcp_closed_without_bytes(stream: &mut TcpStream, peer: &str) {
    match stream.read(&mut [0]).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("{peer} did not close without payload: {result:?}"),
    }
}

#[tokio::test]
async fn anti_dpi_tcp_protocol_reject_stops_unmatched_streams_without_falling_through() {
    protocols::reject_unmatched().await
}

#[tokio::test]
async fn anti_dpi_named_direct_bounds_tcp_inspection_and_preserves_allowed_payload() {
    inspection::bound_inspection().await
}

#[tokio::test]
async fn anti_dpi_named_direct_can_reject_tcp_before_dialing() {
    inspection::reject_before_dial().await
}

#[tokio::test]
async fn anti_dpi_named_direct_rejects_unclassified_tcp_after_inspection_timeout() {
    inspection::reject_after_timeout().await
}

#[tokio::test]
async fn outbound_capabilities_controller_is_authenticated_read_only_and_shared() {
    const ENDPOINT: &str = "/outbound-capabilities";
    let (_stand, _, controller) = start_case(capabilities_config).await;

    let (status, body) = controller_request(controller, Method::GET, ENDPOINT, false).await;
    assert_eq!(status, hyper::StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"message": "Unauthorized"})
    );
    let (status, _) = controller_request(controller, Method::PUT, ENDPOINT, true).await;
    assert_eq!(status, hyper::StatusCode::NOT_FOUND);

    let (status, body) = controller_request(controller, Method::GET, ENDPOINT, true).await;
    assert_eq!(status, hyper::StatusCode::OK);
    let snapshot = blazecore::outbound_capabilities::snapshot();
    assert_eq!(body.as_ref(), serde_json::to_vec(&snapshot).unwrap());
}

#[tokio::test]
async fn anti_dpi_get_rules_reports_configured_profiles_before_traffic_and_after_reload() {
    rules::report_profiles().await
}

#[tokio::test]
async fn anti_dpi_get_rules_reports_effective_udp_repeat_budgets_by_protocol() {
    rules::report_budgets().await
}

fn reserve() -> (std::net::TcpListener, SocketAddr) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    (reservation, address)
}
async fn launch<T>(reservations: T, config: &Value, args: &[&str]) -> (Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, config);
    drop(reservations);
    let mut process = Process::start(&path, args);
    process.wait_for("Servers ready").await;
    (process, directory)
}

#[path = "diagnostics/udp.rs"]
mod udp;

use udp::check_notes;
use udp::connections;

#[path = "diagnostics/tls.rs"]
mod tls;

#[path = "diagnostics/boundaries.rs"]
mod boundaries;

#[path = "diagnostics/protocols.rs"]
mod protocols;

#[path = "diagnostics/inspection.rs"]
mod inspection;

#[path = "diagnostics/rules.rs"]
mod rules;

fn capabilities_config(proxy: SocketAddr, controller: SocketAddr) -> Value {
    json!([
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "rules": [{"conditions": {"any_destination": true}, "action": "block"}],
        },
    ])
}

async fn receive_quic(origin: &UdpSocket, packet: &[u8], repeats_initial: bool) -> SocketAddr {
    let mut data = vec![0; packet.len() + 1];
    let (first_len, peer) = origin.recv_from(&mut data).await.unwrap();
    assert_eq!(&data[..first_len], packet);
    if repeats_initial {
        let (second_len, repeat_peer) = origin.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..second_len], packet);
        assert_eq!(repeat_peer, peer);
    }
    origin.send_to(b"accepted", peer).await.unwrap();
    if !repeats_initial {
        assert!(
            timeout(Duration::from_millis(200), origin.recv_from(&mut data))
                .await
                .is_err(),
            "the replacement UDP profile still repeated a QUIC Initial"
        );
    }
    peer
}

async fn send_controller_request(
    controller: SocketAddr,
    method: Method,
    path: &str,
    authenticated: bool,
) -> (hyper::StatusCode, Bytes) {
    let stream = TcpStream::connect(controller).await.unwrap();
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost");
    if authenticated {
        request = request.header("Authorization", format!("Bearer {SECRET}"));
    }
    let request = request.body(Empty::<Bytes>::new()).unwrap();
    let response = client.send_request(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

type Stand = (Process, tempfile::TempDir);
async fn start_case(
    config: impl FnOnce(SocketAddr, SocketAddr) -> Value,
) -> (Stand, SocketAddr, SocketAddr) {
    let (listener, proxy) = reserve();
    let (api, controller) = reserve();
    let settings = config(proxy, controller);
    let stand = launch((listener, api), &settings, &["--no-reload"]).await;
    (stand, proxy, controller)
}

#[cfg(any(target_os = "linux", windows))]
#[path = "diagnostics/shutdown.rs"]
mod shutdown;
#[cfg(any(target_os = "linux", windows))]
use shutdown::*;

async fn assert_tcp_rejections(controller: SocketAddr, unmatched: usize, explicit_tls: usize) {
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({
            "tcpFlows": unmatched+explicit_tls, "udpDestinations": 0,
            "tcpReasons": {"explicitTls": explicit_tls, "explicitHttp": 0, "unmatched": unmatched},
        }))
    );
}

async fn serve_prepared(origin: &TcpListener) -> TcpStream {
    let (mut stream, _) = origin.accept().await.unwrap();
    let mut data = vec![0; PREPARED.len()];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, PREPARED);
    stream.write_all(b"!").await.unwrap();
    stream
}

async fn open_association(proxy: SocketAddr) -> Socks5UdpAssociation {
    timeout(
        TIMEOUT,
        Socks5UdpAssociation::connect("127.0.0.1", proxy.port()),
    )
    .await
    .expect("SOCKS UDP association setup timed out")
    .unwrap()
}
