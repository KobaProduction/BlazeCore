use std::{net::SocketAddr, ops::Range, path::Path, time::Duration};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, time::timeout};

use super::{Process, replace_config};

const UDP_TIMEOUT: Duration = Duration::from_secs(3);
const QUIET_WINDOW: Duration = Duration::from_millis(350);
const PARTIAL_QUIET: Duration = Duration::from_millis(25);
const REPLY: &[u8] = b"owned DTLS test peer";

// The same captured classic DTLS records used by the sniffer tests in src/sniff/udp.rs.
const CLIENT_HELLO: &str = concat!(
    "16fefd0000000000000000007e010000720000000000000072fefd",
    "668a43523798e064bd806d0c87660de9c611a59bbdfc3892c4e072d94f2cafc4",
    "0000000cc02bc02fc00ac014c02cc0300100003c000d0010000e0403050306030401050106010807",
    "ff01000100000a00080006001d00170018000b00020100000e000900060008000700010000170000",
);
const ENCRYPTED_APPLICATION: &str = concat!(
    "17fefd000100000000000100440001000000000001a4f682b77ecadd10f3f3a2f78d905662",
    "12366ff8209fd77314f5a49352f9bb9bd12f4daba0b4736ae29e46b9714d3b424b3e6d0234736619b5aa0d3f",
);

async fn expect_native(origin: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let mut incoming = [0; 2048];
    let (length, sender) = timeout(UDP_TIMEOUT, origin.recv_from(&mut incoming))
        .await
        .expect("DTLS test datagram did not reach the local origin")
        .unwrap();
    assert_eq!(&incoming[..length], payload);
    assert!(sender.ip().is_loopback());
    sender
}

async fn expect_no_copy(origin: &UdpSocket, wait: Duration) {
    assert!(
        timeout(wait, origin.recv_from(&mut [0; 2048]))
            .await
            .is_err(),
        "the local DTLS route sent an extra datagram before the reply"
    );
}

async fn send_socks_datagram(
    socks: &Socks5UdpAssociation,
    target: &SocksDestination,
    payload: &[u8],
) {
    let frame = encode_udp_datagram(target, payload).unwrap();
    assert_eq!(
        socks
            .socket()
            .send_to(&frame, socks.relay_addr())
            .await
            .unwrap(),
        frame.len(),
    );
}

async fn expect_socks_datagram(
    socks: &Socks5UdpAssociation,
    target: &SocksDestination,
    data: &[u8],
) {
    let expected = encode_udp_datagram(target, data).unwrap();
    let mut frame = [0; 2048];
    let (length, sender) = timeout(UDP_TIMEOUT, socks.socket().recv_from(&mut frame))
        .await
        .expect("the response did not reach SOCKS")
        .unwrap();
    assert_eq!(sender, socks.relay_addr());
    assert_eq!(&frame[..length], expected);
}

async fn exchange(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    payload: &[u8],
    expected_copies: usize,
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let (response, sender) = tokio::join!(
        socks.send_to_with_timeout(target, payload, UDP_TIMEOUT),
        async {
            let sender = expect_native(origin, payload).await;
            for _ in 0..expected_copies {
                assert_eq!(expect_native(origin, payload).await, sender);
            }
            expect_no_copy(origin, QUIET_WINDOW).await;
            origin.send_to(REPLY, sender).await.unwrap();
            sender
        },
    );
    assert_eq!(response.unwrap(), REPLY);
    sender
}

async fn check_first_packet(
    proxy: SocketAddr,
    origin: &UdpSocket,
    first: &[u8],
    expected_copies: usize,
    follow_up: &[u8],
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let sender = exchange(&socks, origin, first, expected_copies).await;
    assert_eq!(exchange(&socks, origin, follow_up, 0).await, sender);
}

async fn start_dtls_proxy(
    path: &Path,
    fixed: &[(SocketAddr, &str)],
    mapped: SocketAddr,
    profiles: Value,
    mapped_profile: &str,
) -> (SocketAddr, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let rules = dtls_rules(fixed, mapped);
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": profiles}},
        {"client_group": "dtls-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"dtls": mapped_profile, "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ]);
    replace_config(path, &config);
    drop(reservation);
    let mut process = Process::start(path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (proxy, process)
}

fn dtls_rules(fixed: &[(SocketAddr, &str)], mapped: std::net::SocketAddr) -> Vec<Value> {
    let udp_port = |origin: SocketAddr| {
        json!({"all": [
            {"network": "udp"},
            {"ip_cidr": ["127.0.0.1/32"]},
            {"destination_port": [origin.port()]},
        ]})
    };
    let mut rules: Vec<_> = fixed
        .iter()
        .map(|&(address, profile)| json!({"conditions": udp_port(address), "anti_dpi": profile}))
        .collect();
    rules.extend([
        json!({"conditions": udp_port(mapped), "client_chain": "dtls-direct"}),
        json!({"conditions": {"any_destination": true}, "action": "block"}),
    ]);
    rules
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_only_the_complete_first_client_hello() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.json"),
        &[(fixed.local_addr().unwrap(), "hello")],
        mapped.local_addr().unwrap(),
        json!({"hello": {"strategy": "dtls_client_hello_repeat"}}),
        "hello",
    )
    .await;
    let hello = decode_hex(CLIENT_HELLO);
    assert_eq!(hello.len(), 139);
    timeout(
        Duration::from_secs(12),
        check_initials(proxy, fixed, mapped, hello),
    )
    .await
    .expect("the local SOCKS DTLS exchanges did not finish");
}

async fn check_fragmented_hello(
    proxy: SocketAddr,
    origin: &UdpSocket,
    fragments: &[Vec<u8>; 3],
    repeat: bool,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let (last, partial) = fragments.split_last().unwrap();
    let peer = send_partial(&socks, &target, origin, partial).await;
    let (reply, ()) = tokio::join!(
        socks.send_to_with_timeout(target, last, UDP_TIMEOUT),
        expect_repeats(origin, last, peer, repeat, fragments),
    );
    assert_eq!(reply.unwrap(), REPLY);
    assert_eq!(
        exchange(&socks, origin, b"later ordinary UDP", 0).await,
        peer
    );
}

async fn send_partial(
    socks: &Socks5UdpAssociation,
    target: &SocksDestination,
    origin: &UdpSocket,
    partial: &[Vec<u8>],
) -> SocketAddr {
    let mut peer = None;
    for fragment in partial {
        send_socks_datagram(socks, target, fragment).await;
        let sender = expect_native(origin, fragment).await;
        assert_eq!(*peer.get_or_insert(sender), sender);
        expect_no_copy(origin, PARTIAL_QUIET).await;
    }

    peer.unwrap()
}

#[tokio::test]
async fn anti_dpi_dtls_opt_in_repeats_each_fragment_only_after_the_first_hello_is_complete() {
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let enabled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.json"),
        &[(default.local_addr().unwrap(), "hello")],
        enabled.local_addr().unwrap(),
        fragment_profiles(),
        "fragmented",
    )
    .await;
    let fragments = hello_fragments();
    timeout(Duration::from_secs(12), async {
        check_fragmented_hello(proxy, &default, &fragments, false).await;
        check_fragmented_hello(proxy, &enabled, &fragments, true).await;
    })
    .await
    .expect("the local fragmented DTLS SOCKS exchanges did not finish");
}

async fn check_ordinary_udp_after_cookie(
    socks: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: &SocksDestination,
    peer: SocketAddr,
) {
    expect_no_copy(origin, QUIET_WINDOW).await;
    origin.send_to(REPLY, peer).await.unwrap();
    expect_socks_datagram(socks, target, REPLY).await;
    assert_eq!(
        exchange(socks, origin, b"later ordinary UDP", 0).await,
        peer
    );
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_only_the_opted_in_client_hello_matching_the_cookie_challenge() {
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let enabled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.json"),
        &[(default.local_addr().unwrap(), "hello")],
        enabled.local_addr().unwrap(),
        retry_profiles(),
        "cookie",
    )
    .await;

    let initial = decode_hex(CLIENT_HELLO);
    let challenge = modeled_hello_verify_request(COOKIE);
    timeout(
        Duration::from_secs(12),
        check_cookie_challenges(proxy, enabled, default, initial, challenge),
    )
    .await
    .expect("the local DTLS cookie retry exchanges did not finish");
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_reordered_unique_fragments_after_each_complete_hello() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.json"),
        &[(fixed.local_addr().unwrap(), "hello")],
        origin.local_addr().unwrap(),
        reorder_profiles(),
        "cookie",
    )
    .await;
    let [initial, retried, challenge] = reordered_hello();
    timeout(
        Duration::from_secs(12),
        observe_reordering(proxy, origin, initial, retried, challenge),
    )
    .await
    .expect("the local reordered DTLS ClientHello exchanges did not finish");
}

fn reordered_hello() -> [Vec<u8>; 3] {
    let initial = decode_hex(CLIENT_HELLO);
    let retried = modeled_cookie_hello(&initial, COOKIE, true);
    let challenge = modeled_hello_verify_request(COOKIE);
    [initial, retried, challenge]
}

#[tokio::test]
async fn anti_dpi_dtls_repeats_grouped_records_once_per_datagram_before_and_after_cookie() {
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let default = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, _process) = start_dtls_proxy(
        &directory.path().join("config.json"),
        &[
            (fixed.local_addr().unwrap(), "grouped"),
            (default.local_addr().unwrap(), "default"),
        ],
        mapped.local_addr().unwrap(),
        grouped_profiles(),
        "grouped",
    )
    .await;
    run_grouped_exchanges(proxy, fixed, mapped, default).await;
}

const COOKIE: &[u8] = b"owned-cookie-abc";

async fn check_initials(
    proxy: std::net::SocketAddr,
    fixed: tokio::net::UdpSocket,
    mapped: tokio::net::UdpSocket,
    hello: Vec<u8>,
) {
    for origin in [&fixed, &mapped] {
        check_first_packet(proxy, origin, &hello, 1, b"later ordinary UDP").await;
    }
    for ineligible in [
        server_hello(),
        decode_hex(ENCRYPTED_APPLICATION),
        client_hello_fragment(&hello, 0, 0..32),
    ] {
        check_first_packet(proxy, &mapped, &ineligible, 0, &hello).await;
    }
}

async fn expect_repeats(
    origin: &UdpSocket,
    last: &[u8],
    peer: std::net::SocketAddr,
    repeat: bool,
    fragments: &[Vec<u8>; 3],
) {
    assert_eq!(expect_native(origin, last).await, peer);
    if repeat {
        for fragment in fragments {
            assert_eq!(expect_native(origin, fragment).await, peer);
        }
    }
    expect_no_copy(origin, QUIET_WINDOW).await;
    origin.send_to(REPLY, peer).await.unwrap();
}

#[path = "dtls_repeat/grouped.rs"]
mod grouped;
use grouped::*;

#[path = "dtls_repeat/packets.rs"]
mod packets;
use packets::*;

#[path = "dtls_repeat/retry.rs"]
mod retry;
use retry::*;
