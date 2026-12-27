use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use blazecore_test_support::{
    quic::h3_alpn_with_extra_offers,
    socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram},
};
use bytes::{Bytes, BytesMut};
use quinn_proto::{
    FixedLengthConnectionIdParser, PartialDecode, TokenLog, TokenReuseError, TokenStore,
};
use rustls::NamedGroup;
use serde_json::{Value, json};
use tokio::{
    net::UdpSocket,
    sync::Notify,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::super::{PROTECTED, Process, quic_relay::bridge_socks, quinn_initials, replace_config};
use super::{
    Reply, origin, origin_configured,
    retry::{client, client_configured, get, initial_token, retry_token, serve_retry},
    serve_probe_connection,
};

const BODY: &[u8] = b"trusted HTTP/3 after QUIC Initial reordering";
const HOLD_MS: u64 = 100;
const INTER_SEND_DELAY_MS: u64 = 45;
const TIMING_TOLERANCE_MS: u64 = 20;
const PAIR: usize = 2;
const WIDE_FLIGHT: usize = 4;
const QUIET_WINDOW: Duration = Duration::from_millis(HOLD_MS + 50);
const TEST_TIMEOUT: Duration = Duration::from_secs(12);

async fn datagram(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; 4096];
    let (length, sender) = socket.recv_from(&mut buffer).await.unwrap();
    buffer.truncate(length);
    (buffer, sender)
}

async fn send_socks(socks: &Socks5UdpAssociation, target: SocketAddr, payload: &[u8]) {
    let frame = encode_udp_datagram(&SocksDestination::Ip(target), payload).unwrap();
    let written = socks
        .socket()
        .send_to(&frame, socks.relay_addr())
        .await
        .unwrap();
    assert_eq!(written, frame.len());
}

#[derive(Clone, Copy)]
enum NativeOrder<'a> {
    InOrder,
    Reversed,
    Paced(&'a [usize]),
}

#[derive(Clone, Copy)]
enum Handshake<'a> {
    WithoutRetry {
        expected_token: &'a [u8],
        initial_datagrams: usize,
    },
    Retry {
        initial_datagrams: usize,
    },
}

async fn check_lone_initial_flush(proxy: SocketAddr, relay: &UdpSocket) {
    let [first, _]: [Vec<u8>; 2] = quinn_initials(NamedGroup::X25519MLKEM768, 2)
        .await
        .try_into()
        .expect("expected the two hybrid Initial fragments");
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let target = relay.local_addr().unwrap();
    let sent_at = Instant::now();
    send_socks(&socks, target, &first).await;
    let (received, peer) = datagram(relay).await;
    assert_eq!(received, first);
    assert!(
        sent_at.elapsed() >= Duration::from_millis(HOLD_MS - 20),
        "the lone Initial was forwarded without the configured hold"
    );
    check_follow_up(socks, target, relay, peer).await;
}

async fn check_follow_up(
    socks: Socks5UdpAssociation,
    target: SocketAddr,
    relay: &UdpSocket,
    peer: SocketAddr,
) {
    let ordinary = b"ordinary UDP after the lone Initial";
    let (reply, ()) = tokio::join!(
        socks.send_to_with_timeout(SocksDestination::Ip(target), ordinary, TEST_TIMEOUT),
        async {
            let (received, sender) = datagram(relay).await;
            assert_eq!(received, ordinary);
            assert_eq!(sender, peer);
            relay.send_to(ordinary, peer).await.unwrap();
        }
    );
    assert_eq!(reply.unwrap(), ordinary);
    assert!(timeout(QUIET_WINDOW, datagram(relay)).await.is_err());
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_preserves_trusted_http3_and_flushes_a_lone_initial() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fixed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy, _process, _directory) = start_mixed(&plain, &fixed, &mapped, &lone).await;
    let (origin, ca) = origin();
    check_mixed_order(proxy, [&plain, &fixed, &mapped], &origin, &ca).await;
    timeout(TEST_TIMEOUT, check_lone_initial_flush(proxy, &lone))
        .await
        .expect("the lone Initial and later UDP did not arrive");
}

async fn check_mixed_order(
    proxy: SocketAddr,
    [plain, fixed, mapped]: [&UdpSocket; 3],
    origin: &quinn::Endpoint,
    ca: &str,
) {
    for (relay, order) in [
        (plain, NativeOrder::InOrder),
        (fixed, NativeOrder::Reversed),
        (mapped, NativeOrder::Reversed),
    ] {
        let endpoint = client(ca, NamedGroup::X25519MLKEM768, Ipv4Addr::LOCALHOST.into());
        check_trusted_h3_order(
            proxy,
            relay,
            (origin, &endpoint),
            order,
            Handshake::WithoutRetry {
                expected_token: &[],
                initial_datagrams: PAIR,
            },
        )
        .await;
    }
}

#[derive(Default)]
struct ObservedNewToken {
    token: Mutex<Option<Bytes>>,
    received: Notify,
}

impl TokenStore for ObservedNewToken {
    fn insert(&self, server_name: &str, token: Bytes) {
        assert_eq!(server_name, PROTECTED);
        assert!(!token.is_empty());
        *self.token.lock().unwrap() = Some(token);
        self.received.notify_one();
    }

    fn take(&self, server_name: &str) -> Option<Bytes> {
        assert_eq!(server_name, PROTECTED);
        self.token.lock().unwrap().take()
    }
}

#[derive(Default)]
struct TestTokenLog(Mutex<HashSet<u128>>);

impl TokenLog for TestTokenLog {
    fn check_and_insert(
        &self,
        nonce: u128,
        _: SystemTime,
        _: Duration,
    ) -> Result<(), TokenReuseError> {
        self.0
            .lock()
            .unwrap()
            .insert(nonce)
            .then_some(())
            .ok_or(TokenReuseError)
    }
}

async fn warm_new_token(
    endpoint: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    tokens: &ObservedNewToken,
) -> Bytes {
    let first = endpoint
        .connect(origin.local_addr().unwrap(), PROTECTED)
        .unwrap();
    let accepting = async {
        let incoming = origin.accept().await.unwrap();
        assert!(!incoming.remote_address_validated());
        assert!(incoming.remote_address().ip().is_loopback());
        incoming.await.unwrap()
    };
    let (client, _server) = tokio::join!(first, accepting);
    let _client = client.unwrap();
    // Keep both trusted connections alive until the client processes NEW_TOKEN.
    tokens.received.notified().await;
    tokens.token.lock().unwrap().as_ref().unwrap().clone()
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_preserves_server_issued_new_token_and_trusted_http3() {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy, _process, _directory) = start_new_token(&relay).await;
    let (origin, endpoint, tokens) = token_pair();
    let expected_token = timeout(TEST_TIMEOUT, warm_new_token(&endpoint, &origin, &tokens))
        .await
        .expect("the trusted origin did not issue NEW_TOKEN");
    check_trusted_h3_order(
        proxy,
        &relay,
        (&origin, &endpoint),
        NativeOrder::Reversed,
        Handshake::WithoutRetry {
            expected_token: &expected_token,
            initial_datagrams: PAIR,
        },
    )
    .await;
}

fn token_pair() -> (quinn::Endpoint, quinn::Endpoint, Arc<ObservedNewToken>) {
    let loopback = Ipv4Addr::LOCALHOST.into();
    let (origin, ca) = origin_configured(loopback, |server| {
        let mut config = quinn_proto::ValidationTokenConfig::default();
        config.sent(1).log(Arc::new(TestTokenLog::default()));
        server.validation_token_config(config);
    });
    let tokens = Arc::new(ObservedNewToken::default());
    let endpoint = client_configured(
        &ca,
        NamedGroup::X25519MLKEM768,
        loopback,
        Some(tokens.clone()),
        |_| {},
    );
    (origin, endpoint, tokens)
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_real_retry_flight_and_preserves_trusted_http3() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profiled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy, _process, _directory) = start_retry_pair(&plain, &profiled).await;
    let (origin, ca) = origin();
    for (relay, order) in [
        (&plain, NativeOrder::InOrder),
        (&profiled, NativeOrder::Reversed),
    ] {
        let endpoint = client(&ca, NamedGroup::X25519MLKEM768, Ipv4Addr::LOCALHOST.into());
        check_trusted_h3_order(
            proxy,
            relay,
            (&origin, &endpoint),
            order,
            Handshake::Retry {
                initial_datagrams: PAIR,
            },
        )
        .await;
    }
}

async fn check_extended_reorder(
    max_initial_datagrams: usize,
    additional_alpn_offers: u8,
    handshake: Handshake<'_>,
) {
    let default_limit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wide_limit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy, _process, _directory) =
        start_extended(&default_limit, &wide_limit, max_initial_datagrams).await;
    let (origin, ca) = origin();
    for (relay, order) in [
        (&default_limit, NativeOrder::InOrder),
        (&wide_limit, NativeOrder::Reversed),
    ] {
        let endpoint = extended_client(&ca, additional_alpn_offers);
        check_trusted_h3_order(proxy, relay, (&origin, &endpoint), order, handshake).await;
    }
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_four_genuine_initials_when_opted_in() {
    check_extended_reorder(
        WIDE_FLIGHT,
        9,
        Handshake::WithoutRetry {
            expected_token: &[],
            initial_datagrams: WIDE_FLIGHT,
        },
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_reverses_three_genuine_initials_after_retry() {
    const INITIAL_DATAGRAMS: usize = 3;
    check_extended_reorder(
        INITIAL_DATAGRAMS,
        6,
        Handshake::Retry {
            initial_datagrams: INITIAL_DATAGRAMS,
        },
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_quic_initial_reorder_paces_custom_order_and_projects_shorter_flights() {
    let full = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let shorter = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_ports = [
        full.local_addr().unwrap().port(),
        shorter.local_addr().unwrap().port(),
    ];
    let (proxy, _process, _directory) = start_paced(target_ports).await;
    check_paced_order(proxy, full, shorter).await;
}

async fn check_paced_order(proxy: SocketAddr, full: UdpSocket, shorter: UdpSocket) {
    let (origin, ca) = origin();
    for (relay, additional_alpn_offers, positions) in [
        (&full, 9, [2, 0, 3, 1].as_slice()),
        (&shorter, 6, [2, 0, 1].as_slice()),
    ] {
        let endpoint = extended_client(&ca, additional_alpn_offers);
        check_trusted_h3_order(
            proxy,
            relay,
            (&origin, &endpoint),
            NativeOrder::Paced(positions),
            Handshake::WithoutRetry {
                expected_token: &[],
                initial_datagrams: positions.len(),
            },
        )
        .await;
    }
}

#[path = "http3_reorder/flight.rs"]
mod flight;
use flight::*;

fn extended_client(ca: &str, additional_alpn_offers: u8) -> quinn::Endpoint {
    client_configured(
        ca,
        NamedGroup::X25519MLKEM768,
        Ipv4Addr::LOCALHOST.into(),
        None,
        |tls| tls.alpn_protocols = h3_alpn_with_extra_offers(additional_alpn_offers),
    )
}

#[path = "http3_reorder/setup.rs"]
mod setup;
use setup::*;
