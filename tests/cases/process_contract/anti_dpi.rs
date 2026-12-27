use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::Process;

#[path = "anti_dpi/cancellation.rs"]
mod cancellation;
#[path = "anti_dpi/coalesced_e2e.rs"]
mod coalesced_e2e;
#[path = "anti_dpi/diagnostics.rs"]
mod diagnostics;
#[path = "anti_dpi/discord.rs"]
mod discord;
#[path = "anti_dpi/dtls_repeat.rs"]
mod dtls_repeat;
#[path = "anti_dpi/failure.rs"]
mod failure;
#[path = "anti_dpi/hostname_split.rs"]
mod hostname_split;
#[path = "anti_dpi/http3.rs"]
mod http3;
#[path = "anti_dpi/http_padding.rs"]
mod http_padding;
#[path = "anti_dpi/ip_family.rs"]
mod ip_family;
#[path = "anti_dpi/lifecycle.rs"]
mod lifecycle;
#[cfg(windows)]
#[path = "anti_dpi/npcap_capture.rs"]
mod npcap_capture;
#[path = "anti_dpi/outbound_auto.rs"]
mod outbound_auto;
#[path = "anti_dpi/paced_repeat.rs"]
mod paced_repeat;
#[path = "anti_dpi/probe_api.rs"]
mod probe_api;
#[path = "anti_dpi/quic_initial.rs"]
mod quic_initial;
#[path = "anti_dpi/quic_relay.rs"]
mod quic_relay;
#[path = "anti_dpi/quic_repeat.rs"]
mod quic_repeat;
#[path = "anti_dpi/sni_split.rs"]
mod sni_split;
#[path = "anti_dpi/stun.rs"]
mod stun;
#[cfg(windows)]
#[path = "anti_dpi/tcp_hop_limit.rs"]
mod tcp_hop_limit;
#[cfg(windows)]
#[path = "anti_dpi/tcp_segment_capture.rs"]
mod tcp_segment_capture;
#[cfg(windows)]
#[path = "anti_dpi/udp_dont_fragment.rs"]
mod udp_dont_fragment;
#[cfg(windows)]
#[path = "anti_dpi/windows_console.rs"]
mod windows_console;
#[cfg(all(any(unix, windows), feature = "wireguard"))]
#[path = "anti_dpi/wireguard_repeat.rs"]
mod wireguard_repeat;

const PROTECTED: &str = "protected.test";
const ORDINARY: &str = "ordinary.test";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

fn initial_config(proxy: SocketAddr, destination: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"video": {"strategy": "tls_record_split"}}}},
        {
            "address": proxy.to_string(),
            "protocol": {"type": "socks"},
            "rules": [
                {
                    "conditions": {"all": [{"protocol": "tls"}, {"domain": [PROTECTED]}]},
                    "anti_dpi": "video",
                    "override_address": destination.to_string(),
                },
                {
                    "conditions": {"domain": [ORDINARY]},
                    "override_address": destination.to_string(),
                }
            ]
        }
    ])
}

fn replace_config(path: &Path, config: &Value) {
    use std::io::Write;

    let mut next = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    next.write_all(
        blazecore_test_support::config::to_string(config)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    next.persist(path).unwrap();
}

async fn socks_connection(proxy: SocketAddr, name: &str) -> TcpStream {
    try_socks_connection_at(proxy, name, 443).await.unwrap()
}

async fn try_socks_connection_at(
    proxy: SocketAddr,
    name: &str,
    port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 3, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    check_socks_response(&mut stream).await?;
    Ok(stream)
}

async fn check_socks_response(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!((reply[0], reply[2]), (5, 0));
    let address_size = match reply[3] {
        1 => 4,
        4 => 16,
        _ => panic!("unexpected SOCKS reply {reply:?}"),
    };
    stream.read_exact(&mut [0; 18][..address_size + 2]).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("SOCKS CONNECT failed: {reply:?}"),
        ));
    }
    Ok(())
}

async fn check_tcp_route(proxy: SocketAddr, server: &TcpListener, payload: &[u8]) {
    check_tcp_exchange(proxy, server, ORDINARY, payload, payload).await;
}

async fn check_tcp_exchange(
    proxy: SocketAddr,
    server: &TcpListener,
    target: &str,
    payload: &[u8],
    expected: &[u8],
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let send = async {
            let mut client = socks_connection(proxy, target).await;
            client.write_all(payload).await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
        };
        let receive = serve_tcp_exchange(server, expected);
        tokio::join!(send, receive);
    })
    .await
    .expect("TCP protocol rule did not reach the expected origin");
}

#[tokio::test]
async fn anti_dpi_http_host_case_rewrites_only_the_selected_first_head() {
    host_cases::selected_host().await
}

#[tokio::test]
async fn anti_dpi_http_absolute_form_profiles_only_matching_authorities_without_rerouting() {
    host_cases::absolute_form().await
}

#[tokio::test]
async fn anti_dpi_named_direct_outbound_is_shared_by_rules() {
    host_cases::direct_outbound().await
}

#[tokio::test]
async fn anti_dpi_socks_http_rule_classifies_without_using_the_host_hint() {
    host_cases::socks_classification().await
}

#[tokio::test]
async fn anti_dpi_socks_restores_https_through_the_record_filter() {
    tcp_writes::record_filter().await
}

async fn serve_probe(
    origin: &TcpListener,
    acceptor: &TlsAcceptor,
    body: Option<&[u8]>,
    probe_done: &tokio::sync::Notify,
) {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (socket, _) = origin.accept().await.unwrap();
    let mut tls = BufReader::new(acceptor.accept(socket).await.unwrap());
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    let method = if body.is_some() { "GET" } else { "HEAD" };
    assert_eq!(line, format!("{method} /test?phase=anti-dpi HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let response = probe_response(body);
    tls.get_mut().write_all(&response).await.unwrap();
    tls.get_mut().flush().await.unwrap();
    probe_done.notified().await;
}

fn probe_response(body: Option<&[u8]>) -> Vec<u8> {
    let mut response = match body {
        None => b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(),
        Some([]) => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        // The probe must return before the body is complete.
        Some(first) => format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            first.len() + 1
        )
        .into_bytes(),
    };
    response.extend_from_slice(body.unwrap_or_default());
    response
}

#[tokio::test]
async fn anti_dpi_probe_compares_the_same_https_target_over_both_socks_routes() {
    comparison::compare_https().await
}

#[test]
fn anti_dpi_check_rejects_unknown_profile_and_unsupported_chain() {
    let addr = "127.0.0.1:1080".parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let config = blazecore_test_support::config::document(&initial_config(addr, addr));
    for (case, value, message) in [
        ("anti_dpi", json!("missing"), "unknown anti_dpi profile"),
        (
            "reject",
            json!({"type": "reject"}),
            "anti_dpi requires an allow rule",
        ),
        (
            "proxy hop",
            json!({"type": "route", "target": "proxy"}),
            "anti_dpi requires one Direct hop",
        ),
    ] {
        invalid_chain(&path, &config, case, value, message);
    }
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_preserves_https_over_socks() {
    tcp_writes::split_https().await
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_delays_remaining_bytes_over_socks() {
    tcp_writes::split_delay().await
}

#[tokio::test]
async fn anti_dpi_tcp_write_split_applies_a_delay_sequence_over_socks() {
    tcp_writes::delay_sequence().await
}

fn check_invalid_config(path: &std::path::Path, config: &Value, expected: &str) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{expected}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "{stderr}");
}

async fn quinn_initial() -> Vec<u8> {
    quinn_initials(rustls::NamedGroup::X25519, 1)
        .await
        .pop()
        .unwrap()
}

async fn quinn_initials(group: rustls::NamedGroup, packet_count: usize) -> Vec<Vec<u8>> {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    configure_quinn(&mut client, group);
    let _connecting = client
        .connect(sink.local_addr().unwrap(), "quic.test")
        .unwrap();
    let mut packets = Vec::with_capacity(packet_count);
    for _ in 0..packet_count {
        let mut packet = vec![0; 2048];
        let size = tokio::time::timeout(Duration::from_secs(4), sink.recv(&mut packet))
            .await
            .expect("Quinn did not send an Initial packet")
            .unwrap();
        packet.truncate(size);
        packets.push(packet);
    }
    client.close(0u32.into(), b"");
    packets
}

fn configure_quinn(client: &mut quinn::Endpoint, group: rustls::NamedGroup) {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|supported| supported.name() == group);
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
}

#[tokio::test]
async fn anti_dpi_quic_initial_routes_an_ip_target_by_visible_hostname() {
    udp_routes::sniff_routes().await
}

#[tokio::test]
async fn anti_dpi_proxy_rules_route_quic_and_wireguard_datagrams_intact() {
    udp_routes::datagram_routes().await
}

async fn start_stand<T>(path: &Path, config: &Value, reservations: T) -> Process {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
    drop(reservations);
    let mut process = Process::start(path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    process
}

#[path = "anti_dpi/host_cases.rs"]
mod host_cases;

fn invalid_chain(path: &std::path::Path, config: &Value, case: &str, value: Value, message: &str) {
    let mut invalid = config.clone();
    invalid["outbounds"]["proxy"] =
        json!({"server": "127.0.0.1:1081", "protocol": {"type": "socks"}});
    let rule = &mut invalid["routing"]["fixture-policy-1"]["rules"][0];
    rule[if case == "anti_dpi" {
        "anti_dpi"
    } else {
        "action"
    }] = value;
    std::fs::write(path, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert_command_rejected(path, case, message);
}

fn assert_command_rejected(path: &std::path::Path, case: &str, message: &str) {
    let check = std::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&check.stderr);
    let stdout = String::from_utf8_lossy(&check.stdout);
    assert!(!check.status.success(), "{case} passed check");
    assert!(
        stderr.contains(message) || stdout.contains(message),
        "{case}: {stderr}\n{stdout}"
    );
}

#[path = "anti_dpi/comparison.rs"]
mod comparison;

#[path = "anti_dpi/udp_routes.rs"]
mod udp_routes;

#[path = "anti_dpi/tcp_writes.rs"]
mod tcp_writes;

#[path = "anti_dpi/tls.rs"]
mod tls;
use tls::*;

async fn serve_tcp_exchange(server: &TcpListener, expected: &[u8]) {
    let (mut stream, _) = server.accept().await.unwrap();
    let mut bytes = vec![0; expected.len()];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
    stream.write_all(b"ok").await.unwrap();
}
