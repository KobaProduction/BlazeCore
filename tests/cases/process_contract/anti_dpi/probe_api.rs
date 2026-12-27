use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use blazecore::anti_dpi_probe::{
    DiscordDiscoveryPhase, DiscordDiscoveryProbeRequest, FailureReason, HttpProbeOptions, Phase,
    ProbeRequest, Sample, SingleDiscordDiscoveryProbeRequest, SingleProbeReport,
    SingleProbeRequest, SocksTraffic, Transport, compare, compare_discord_discovery,
    compare_discord_discovery_with_timeout, compare_with_options, compare_with_timeout, probe,
    probe_discord_discovery, probe_discord_discovery_with_timeout, probe_with_timeout,
};
use blazecore_test_support::socks5::{SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, oneshot},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

use super::{
    PROTECTED, Process,
    cancellation::{bind_after_release, observe_initial_repeat},
    discord::{DISCOVERY_SSRC, voice_ip_discovery_request, voice_ip_discovery_response},
    http3, serve_probe, tls_pair,
};

#[cfg(feature = "ffi")]
#[path = "probe_ffi_tests.rs"]
mod ffi;

const QUIET_WINDOW: Duration = Duration::from_millis(100);
const PROBE_DEADLINE_MS: u64 = 300;
const PROBE_DEADLINE: Duration = Duration::from_millis(PROBE_DEADLINE_MS);
const EXPECTED_BODY_PREFIX: &str = "fixture-prefix";
const FIRST_BODY_FRAME: &[u8] = b"fixture-";
const LAST_BODY_FRAME: &[u8] = b"prefix-private-tail";
const UNRELATED_BODY: &[u8] = b"unrelated-private-body";

async fn start_proxy<const N: usize>(
    config: Value,
    reservations: [std::net::TcpListener; N],
) -> (tempfile::TempDir, Process) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    drop(reservations);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (directory, process)
}

async fn notify_probe_done<T>(future: impl Future<Output = T>, done: &Notify) -> T {
    let result = future.await;
    done.notify_one();
    result
}

#[tokio::test]
async fn anti_dpi_single_probe_api_reaches_https_and_http3() {
    https::probe_once().await
}

#[tokio::test]
async fn anti_dpi_https_probe_reports_close_during_headers_and_body() {
    https::report_close().await
}

#[tokio::test]
async fn anti_dpi_probe_api_returns_owned_typed_http3_report() {
    https::typed_http3().await
}

#[tokio::test]
async fn anti_dpi_probe_matches_get_body_prefix_over_https_and_http3() {
    prefix::check_body_prefix().await
}

#[tokio::test]
async fn anti_dpi_probe_http2_cli_requires_h2_and_matches_body_prefix() {
    http2::require_h2().await
}

#[tokio::test]
async fn anti_dpi_discord_gateway_cli_requires_hello_without_sending_app_frames() {
    gateway::check_hello().await
}

#[cfg(feature = "ffi")]
use gateway::serve_gateway_event;

#[tokio::test]
async fn anti_dpi_probe_http2_api_drop_closes_an_active_request() {
    http2::cancel_request().await
}

fn http2_acceptor(tls: &tokio_rustls::TlsAcceptor) -> tokio_rustls::TlsAcceptor {
    let mut config = tls.config().as_ref().clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
}

async fn serve_https_body_prefix(
    listener: &TcpListener,
    tls: &tokio_rustls::TlsAcceptor,
    done: &Notify,
) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, "GET /test?phase=anti-dpi HTTP/1.1\r\n");
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let response = chunked_body();
    stream.get_mut().write_all(&response).await.unwrap();
    stream.get_mut().flush().await.unwrap();
    done.notified().await;
}

fn chunked_body() -> Vec<u8> {
    let mut response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for frame in [FIRST_BODY_FRAME, LAST_BODY_FRAME] {
        response.extend_from_slice(format!("{:x}\r\n", frame.len()).as_bytes());
        response.extend_from_slice(frame);
        response.extend_from_slice(b"\r\n");
    }
    response
}

#[tokio::test]
async fn anti_dpi_probe_checks_get_ranges_over_https_http2_and_http3() {
    ranges::check_ranges().await
}

async fn forward_control(listener: TcpListener, upstream: SocketAddr, eof: oneshot::Sender<()>) {
    let (socket, _) = listener.accept().await.unwrap();
    let upstream = TcpStream::connect(upstream).await.unwrap();
    let (mut client_read, mut client_write) = socket.into_split();
    let (mut server_read, mut server_write) = upstream.into_split();
    tokio::join!(
        async {
            tokio::io::copy(&mut client_read, &mut server_write)
                .await
                .unwrap();
            let _ = eof.send(());
            server_write.shutdown().await.unwrap();
        },
        forward_control_reply(&mut server_read, &mut client_write),
    );
}

#[tokio::test]
async fn anti_dpi_probe_api_drop_closes_control_and_releases_native_outbound() {
    control::release_outbound().await
}

async fn accept_probe_udp_associate(listener: &TcpListener) -> TcpStream {
    let mut control = accept_probe_greeting(listener).await;
    control.write_all(&[5, 0]).await.unwrap();

    let (address_type, hint_len) = if listener.local_addr().unwrap().is_ipv4() {
        (1, 6)
    } else {
        (4, 18)
    };
    let mut request = [0; 4];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 3, 0, address_type]);
    let mut hint = [0; 18];
    control.read_exact(&mut hint[..hint_len]).await.unwrap();
    assert_eq!(
        hint, [0; 18],
        "UDP ASSOCIATE source hint must be unspecified"
    );
    control
}

async fn reply_to_probe_udp_associate(control: &mut TcpStream, relay_addr: SocketAddr) {
    let mut reply = vec![5, 0, 0];
    match relay_addr {
        SocketAddr::V4(address) => {
            reply.push(1);
            reply.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            reply.push(4);
            reply.extend_from_slice(&address.ip().octets());
        }
    }
    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
    control.write_all(&reply).await.unwrap();
}

const DISCOVERY_TRAFFIC: SocksTraffic = SocksTraffic {
    tcp_sent_bytes: 13,
    tcp_received_bytes: 12,
    udp_sent_bytes: 84,
    udp_received_bytes: 84,
};

async fn serve_single_discovery(listener: &TcpListener, relay: &UdpSocket, target: SocketAddr) {
    let mut control = accept_probe_udp_associate(listener).await;
    reply_to_probe_udp_associate(&mut control, relay.local_addr().unwrap()).await;
    let mut buffer = [0; 128];
    let (length, peer) = relay.recv_from(&mut buffer).await.unwrap();
    let destination = SocksDestination::Ip(target);
    let request = voice_ip_discovery_request();
    assert_eq!(
        &buffer[..length],
        encode_udp_datagram(&destination, &request).unwrap()
    );
    let response = voice_ip_discovery_response(&request, peer);
    let response = encode_udp_datagram(&destination, &response).unwrap();
    relay.send_to(&response, peer).await.unwrap();
    assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
}

async fn assert_single_discovery_quiet(listener: &TcpListener, relay: &UdpSocket) {
    let mut buffer = [0; 128];
    let (control, udp) = tokio::join!(
        timeout(QUIET_WINDOW, listener.accept()),
        timeout(QUIET_WINDOW, relay.recv_from(&mut buffer))
    );
    assert!(
        control.is_err(),
        "single probe opened another SOCKS connection"
    );
    assert!(udp.is_err(), "single probe sent another Discovery datagram");
}

#[tokio::test]
async fn anti_dpi_single_probe_api_reaches_discord_discovery_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let request = SingleDiscordDiscoveryProbeRequest {
        target,
        ssrc: DISCOVERY_SSRC,
        socks: listener.local_addr().unwrap(),
    };
    let (report, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            probe_discord_discovery_with_timeout(request, Duration::from_secs(3)),
            serve_single_discovery(&listener, &relay, target)
        )
    })
    .await
    .expect("single Discord Discovery probe did not finish");
    let report = report.unwrap();
    assert_discovery_report(report);
    assert_single_discovery_quiet(&listener, &relay).await;
}

fn assert_discovery_report(report: blazecore::anti_dpi_probe::SingleDiscordDiscoveryReport) {
    assert_eq!(report.transport, "discord_discovery");
    assert!(report.sample.reachable);
    assert!(report.sample.error.is_none());
    assert!(report.sample.failed_phase.is_none());
    assert!(report.sample.failure_reason.is_none());
    assert!(json!(&report.sample).get("failure_reason").is_none());
    assert_eq!(report.sample.socks_traffic, DISCOVERY_TRAFFIC);
}

#[tokio::test]
async fn anti_dpi_probe_api_drop_closes_discord_discovery_control() {
    control::release_discovery().await
}

#[tokio::test]
async fn anti_dpi_probe_api_reports_http3_control_eof_after_initial() {
    control::report_eof().await
}

#[tokio::test]
async fn anti_dpi_probe_api_uses_http3_relay_family_for_udp() {
    control::check_relay_family().await
}

#[tokio::test]
async fn anti_dpi_probe_api_rejects_bad_requests_before_connecting() {
    validation::validate_requests().await
}

async fn accept_probe_greeting(listener: &TcpListener) -> TcpStream {
    let (mut control, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control
}

fn read_probe_cli_report(output: std::process::Output, expected_exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    serde_json::from_str(stdout).unwrap()
}

#[tokio::test]
async fn anti_dpi_single_probe_cli_reports_one_sample_and_uses_documented_exit_codes() {
    cli::exit_codes().await
}

#[cfg(unix)]
#[tokio::test]
async fn anti_dpi_probe_cli_ctrl_c_closes_live_control_without_a_report() {
    assert_probe_cli_interrupted(|pid| {
        let pid = libc::pid_t::try_from(pid).unwrap();
        assert!(pid > 0);
        // The fixture owns this live child, and a positive PID targets only that process.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    })
    .await;
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires a Windows console session and private process job"]
async fn anti_dpi_probe_cli_ctrl_c_closes_live_control_without_a_report() {
    super::windows_console::run_probe_worker().await;
}

#[cfg(any(unix, windows))]
pub(super) async fn assert_probe_cli_interrupted(signal: impl FnOnce(u32)) {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut child = spawn_stalled_probe(&baseline, &strategy);
    let mut control = timeout(Duration::from_secs(3), accept_probe_greeting(&baseline))
        .await
        .expect("probe did not start its baseline SOCKS handshake");
    // Keep the baseline handshake pending until the owned process receives Ctrl+C.
    assert!(child.try_wait().unwrap().is_none());
    signal(child.id().unwrap());
    let received = timeout(Duration::from_secs(3), control.read(&mut [0]))
        .await
        .expect("baseline SOCKS control stayed open after Ctrl+C")
        .unwrap();
    assert_eq!(received, 0);
    assert_interrupted(child, &strategy).await;
}

#[cfg(any(unix, windows))]
async fn assert_interrupted(child: tokio::process::Child, strategy: &TcpListener) {
    let output = timeout(Duration::from_secs(3), child.wait_with_output())
        .await
        .expect("interrupted probe did not exit")
        .unwrap();
    assert_eq!(output.status.code(), Some(130), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(output.stderr, b"Anti-DPI probe: interrupted\n");
    assert!(
        timeout(QUIET_WINDOW, strategy.accept()).await.is_err(),
        "interrupted probe opened its strategy route"
    );
}

#[tokio::test]
async fn anti_dpi_probe_api_uses_an_independent_timeout_for_each_route() {
    cli::route_timeout().await
}

#[tokio::test]
async fn anti_dpi_probe_cli_applies_timeout_to_both_discord_attempts() {
    cli::discord_timeout().await
}

#[path = "probe_api/https.rs"]
mod https;

#[path = "probe_api/prefix.rs"]
mod prefix;

#[path = "probe_api/http2.rs"]
mod http2;

#[path = "probe_api/gateway.rs"]
mod gateway;

#[path = "probe_api/ranges.rs"]
mod ranges;

#[path = "probe_api/control.rs"]
mod control;

#[path = "probe_api/validation.rs"]
mod validation;

#[path = "probe_api/cli.rs"]
mod cli;

#[cfg(any(unix, windows))]
fn spawn_stalled_probe(baseline: &TcpListener, strategy: &TcpListener) -> tokio::process::Child {
    use std::process::Stdio;
    tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([
            "probe-anti-dpi",
            "--timeout-ms",
            "20000",
            "https://127.0.0.1:4433/",
            &baseline.local_addr().unwrap().to_string(),
            &strategy.local_addr().unwrap().to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

#[path = "probe_api/origins.rs"]
mod origins;
use origins::*;

async fn forward_control_reply(
    server: &mut tokio::net::tcp::OwnedReadHalf,
    client: &mut tokio::net::tcp::OwnedWriteHalf,
) {
    tokio::io::copy(server, client).await.unwrap();
    client.shutdown().await.unwrap();
}
