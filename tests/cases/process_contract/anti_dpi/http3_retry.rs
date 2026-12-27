use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use blazecore_test_support::socks5::Socks5UdpAssociation;
use bytes::{Buf, Bytes};
use quinn_proto::{TimeSource, TokenLog, TokenReuseError, TokenStore, ValidationTokenConfig};
use rustls::{
    NamedGroup,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, sync::Notify, time::timeout};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use super::super::quic_relay::bridge_socks;
use super::{PROTECTED, Process, Reply, origin_configured, origin_on, serve_probe_connection};

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(12);
const RESPONSE: &[u8] = b"validated QUIC Retry";
const INITIAL_MTU: u16 = 1200;
const QUOTA_COLD_COPIES: u8 = 2;

fn long_header_payload(packet: &[u8], kind: u8) -> Option<&[u8]> {
    let (header, remaining) = packet.split_at_checked(5)?;
    if header[0] & 0xf0 != kind || header[1..] != 1u32.to_be_bytes() {
        return None;
    }
    let remaining = strip_connection_id(remaining)?;
    strip_connection_id(remaining)
}

fn strip_connection_id(bytes: &[u8]) -> Option<&[u8]> {
    let (&length, rest) = bytes.split_first()?;
    rest.get(usize::from(length)..)
}

pub(super) fn initial_token(packet: &[u8]) -> Option<&[u8]> {
    let bytes = long_header_payload(packet, 0xc0)?;
    let field_width = 1 << (bytes.first()? >> 6);
    let (field, body) = bytes.split_at_checked(field_width)?;
    let length = field[1..]
        .iter()
        .fold(u64::from(field[0] & 0x3f), |length, &byte| {
            (length << 8) | u64::from(byte)
        });
    body.get(..usize::try_from(length).ok()?)
}

pub(super) fn retry_token(packet: &[u8]) -> Option<&[u8]> {
    let body = long_header_payload(packet, 0xf0)?;
    body.get(..body.len().checked_sub(16)?)
}

struct RetryRelay {
    initials_before_retry: usize,
    peer: Option<SocketAddr>,
    cold_initials: Vec<Vec<u8>>,
    cold_token: Bytes,
    expected_cold_copies: Option<u8>,
    cold_copies: u8,
    server_token: Option<Vec<u8>>,
    retry_initials: Vec<Vec<u8>>,
    copy_forwarded: bool,
    protected: HashSet<Vec<u8>>,
}

impl RetryRelay {
    fn new(initials_before_retry: usize, expected_cold_copies: Option<u8>) -> Self {
        Self {
            initials_before_retry,
            peer: None,
            cold_initials: Vec::new(),
            cold_token: Bytes::new(),
            expected_cold_copies,
            cold_copies: 0,
            server_token: None,
            retry_initials: Vec::new(),
            copy_forwarded: false,
            protected: HashSet::new(),
        }
    }

    fn forward<'a>(
        &'a mut self,
        packet: &'a [u8],
        source: SocketAddr,
        origin: SocketAddr,
    ) -> Option<(SocketAddr, &'a [u8])> {
        if source == origin {
            self.record_retry(packet);
            return self.peer.map(|peer| (peer, packet));
        }
        assert_eq!(*self.peer.get_or_insert(source), source);
        if self.server_token.is_none() {
            return self.admit_cold_initial(packet).map(|first| (origin, first));
        }
        if let Some(token) = initial_token(packet) {
            return (self.server_token.as_deref() == Some(token)
                && self.admit_retry_initial(packet))
            .then_some((origin, packet));
        }
        self.admit_protected(packet).then_some((origin, packet))
    }

    fn admit_cold_initial(&mut self, packet: &[u8]) -> Option<&[u8]> {
        if let Some(expected_copies) = self.expected_cold_copies {
            return self.wait_for_cold_copies(packet, expected_copies);
        }
        if self.cold_initials.len() == self.initials_before_retry
            || self.cold_initials.iter().any(|initial| initial == packet)
        {
            return None;
        }
        self.assert_cold_token(packet);
        self.cold_initials.push(packet.to_vec());
        // Wait for the full initial flight to leave the proxy before eliciting Retry.
        if self.cold_initials.len() < self.initials_before_retry {
            return None;
        }
        self.cold_initials.first().map(Vec::as_slice)
    }

    fn assert_cold_token(&self, packet: &[u8]) {
        assert!(
            initial_token(packet) == Some(self.cold_token.as_ref()),
            "the first flight did not carry the expected validation token",
        );
    }

    fn wait_for_cold_copies(&mut self, packet: &[u8], expected_copies: u8) -> Option<&[u8]> {
        self.assert_cold_token(packet);
        assert_eq!(packet.len(), usize::from(INITIAL_MTU));
        if self.cold_initials.is_empty() {
            self.cold_initials.push(packet.to_vec());
            return None;
        }
        let original = self.cold_initials[0].as_slice();
        assert!(packet == original, "expected an exact copy before Retry");
        self.cold_copies += 1;
        assert!(self.cold_copies <= expected_copies);
        (self.cold_copies == expected_copies).then_some(original)
    }

    fn admit_retry_initial(&mut self, packet: &[u8]) -> bool {
        if self.retry_initials.is_empty() {
            if self.expected_cold_copies.is_some() {
                assert_eq!(packet.len(), usize::from(INITIAL_MTU));
            }
            self.retry_initials.push(packet.to_vec());
            return false;
        }
        if self.retry_initials[0].as_slice() == packet {
            assert!(
                !self.copy_forwarded,
                "unexpected extra copy of dropped Initial"
            );
            self.copy_forwarded = true;
            return true;
        }
        Self::admit_later_initial(self, packet)
    }

    fn admit_later_initial(&mut self, packet: &[u8]) -> bool {
        if !self.copy_forwarded {
            // A new packet number must not recover the selected loss in this test.
            return false;
        }
        if self.retry_initials.iter().any(|initial| initial == packet) {
            return false;
        }
        self.retry_initials.push(packet.to_vec());
        true
    }

    fn admit_protected(&mut self, packet: &[u8]) -> bool {
        if !self.copy_forwarded {
            return false;
        }
        if packet.first().is_some_and(|byte| byte & 0x80 == 0) {
            assert!(
                self.protected.insert(packet.to_vec()),
                "unexpected 1-RTT copy"
            );
        }
        true
    }
}

async fn observe(
    socket: UdpSocket,
    origin: SocketAddr,
    mut relay: RetryRelay,
    done: &CancellationToken,
) -> RetryRelay {
    let mut buffer = [0; 2048];
    loop {
        let received = tokio::select! {
            biased;
            _ = done.cancelled() => return relay,
            datagram = socket.recv_from(&mut buffer) => datagram,
        };
        let Some((length, source)) = received_datagram(received, relay.copy_forwarded) else {
            continue;
        };
        let packet = &buffer[..length];
        if let Some((destination, payload)) = relay.forward(packet, source, origin) {
            socket.send_to(payload, destination).await.unwrap();
        }
    }
}

pub(super) async fn serve_retry(
    origin: &quinn::Endpoint,
    relay: SocketAddr,
    body: &'static [u8],
    done: &Notify,
) {
    let first = origin.accept().await.unwrap();
    assert_eq!(first.remote_address(), relay);
    assert!(!first.remote_address_validated());
    assert!(first.may_retry());
    first.retry().unwrap();
    let validated = origin.accept().await.unwrap();
    assert_eq!(validated.remote_address(), relay);
    assert!(validated.remote_address_validated());
    assert!(!validated.may_retry());
    serve_probe_connection(validated.await.unwrap(), Reply::Get(Some(body)), done).await;
}

pub(super) async fn run_retry_exchange(
    group: NamedGroup,
    initials_per_flight: usize,
    ingress_ip: IpAddr,
    egress_ip: IpAddr,
) {
    run_retry_exchange_with_payload_quota(group, initials_per_flight, ingress_ip, egress_ip, None)
        .await;
}

async fn run_retry_exchange_with_payload_quota(
    group: NamedGroup,
    initials_per_flight: usize,
    ingress_ip: IpAddr,
    egress_ip: IpAddr,
    repeat_payload_quota: Option<u32>,
) {
    assert!(ingress_ip.is_loopback() && egress_ip.is_loopback());
    let (origin, ca) = origin_on(egress_ip);
    let endpoint = client(&ca, group, ingress_ip);
    let mut profile = json!({"strategy": "quic_initial_repeat"});
    if let Some(quota) = repeat_payload_quota {
        profile["repeat_copies"] = json!(QUOTA_COLD_COPIES);
        profile["max_repeat_payload_bytes"] = json!(quota);
    }
    let relay = RetryRelay::new(
        initials_per_flight,
        repeat_payload_quota.map(|_| QUOTA_COLD_COPIES),
    );
    let evidence = run_profiled_retry_exchange(&origin, &endpoint, profile, relay).await;
    assert_eq!(evidence.cold_initials.len(), initials_per_flight);
    assert!(evidence.retry_initials.len() >= initials_per_flight);
    if repeat_payload_quota.is_some() {
        assert_eq!(evidence.cold_copies, QUOTA_COLD_COPIES);
    }
}

async fn run_profiled_retry_exchange(
    origin: &quinn::Endpoint,
    endpoint: &quinn::Endpoint,
    profile: serde_json::Value,
    observation: RetryRelay,
) -> RetryRelay {
    let (path, _proxy, _directory) = retry_path(origin, endpoint, profile).await;
    let origin_addr = path.origin_addr;
    let evidence = timeout(
        FIXTURE_TIMEOUT,
        path.exchange(origin, endpoint, observation),
    )
    .await
    .expect("HTTP/3 GET stalled waiting for the byte-identical Retry Initial copy");
    check_evidence(evidence, origin_addr)
}

async fn retry_path(
    origin: &quinn::Endpoint,
    endpoint: &quinn::Endpoint,
    profile: Value,
) -> (RetryPath, Process, tempfile::TempDir) {
    let client_addr = endpoint.local_addr().unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let ingress = SocketAddr::new(client_addr.ip(), 0);
    let relay = UdpSocket::bind(SocketAddr::new(origin_addr.ip(), 0))
        .await
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let (proxy_addr, proxy, directory) = launch_retry(ingress, relay_addr, profile).await;

    let bridge = UdpSocket::bind(ingress).await.unwrap();
    let path = RetryPath {
        bridge,
        relay,
        proxy_addr,
        client_addr,
        origin_addr,
        relay_addr,
    };
    (path, proxy, directory)
}

async fn launch_retry(
    ingress: SocketAddr,
    relay_addr: SocketAddr,
    profile: Value,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let reservation = std::net::TcpListener::bind(ingress).unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = retry_config(proxy_addr, relay_addr, profile);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.json");
    super::write_stand(&path, &config);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (proxy_addr, proxy, directory)
}

fn check_evidence(evidence: RetryRelay, origin_addr: SocketAddr) -> RetryRelay {
    assert_eq!(
        evidence.peer.expect("observed native UDP peer").ip(),
        origin_addr.ip()
    );
    assert!(evidence.copy_forwarded);
    assert!(
        !evidence.protected.is_empty(),
        "expected protected 1-RTT traffic"
    );
    evidence
}

#[tokio::test]
async fn anti_dpi_http3_recovers_retry_initial_loss_after_expired_new_token() {
    let (origin, endpoint, observation) = expired_token_setup().await;
    let evidence = run_profiled_retry_exchange(
        &origin,
        &endpoint,
        json!({
            "strategy": "quic_initial_repeat",
            "repeat_copies": 1,
            "max_initial_datagrams": 2,
            "max_repeat_payload_bytes": 2 * u32::from(INITIAL_MTU),
        }),
        observation,
    )
    .await;
    assert_eq!(evidence.cold_initials.len(), 1);
    assert_eq!(evidence.cold_copies, 1);
    assert!(evidence.server_token.is_some());
}

#[tokio::test]
async fn anti_dpi_http3_recovers_first_retry_initial_loss_over_socks() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    run_retry_exchange(NamedGroup::X25519, 1, ip, ip).await;
}

#[tokio::test]
async fn anti_dpi_http3_retry_shares_repeat_payload_budget_across_flights() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let quota = 3 * u32::from(INITIAL_MTU);
    run_retry_exchange_with_payload_quota(NamedGroup::X25519, 1, ip, ip, Some(quota)).await;
}

#[tokio::test]
async fn anti_dpi_http3_recovers_fragmented_hybrid_retry_initial_loss_over_socks() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    run_retry_exchange(NamedGroup::X25519MLKEM768, 2, ip, ip).await;
}

impl RetryRelay {
    fn record_retry(&mut self, packet: &[u8]) {
        if let Some(token) = retry_token(packet) {
            assert!(!token.is_empty());
            assert!(
                token != self.cold_token.as_ref(),
                "expected a distinct Retry token"
            );
            assert!(self.server_token.replace(token.to_vec()).is_none());
        }
    }
}

fn retry_config(proxy_addr: SocketAddr, relay_addr: SocketAddr, profile: Value) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": profile}}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [{
                "conditions": {"network": "udp"},
                "client_chain": "direct",
                "anti_dpi": "repeat",
                "override_address": relay_addr,
            }],
        },
    ])
}

async fn request_and_finish(
    endpoint: &quinn::Endpoint,
    bridge: &UdpSocket,
    origin_addr: SocketAddr,
    done: &CancellationToken,
    server_done: &Notify,
) {
    get(
        endpoint,
        bridge.local_addr().unwrap(),
        origin_addr,
        RESPONSE,
    )
    .await;
    done.cancel();
    server_done.notify_one();
}

struct RetryPath {
    bridge: UdpSocket,
    relay: UdpSocket,
    proxy_addr: SocketAddr,
    client_addr: SocketAddr,
    origin_addr: SocketAddr,
    relay_addr: SocketAddr,
}
impl RetryPath {
    async fn exchange(
        self,
        origin: &quinn::Endpoint,
        endpoint: &quinn::Endpoint,
        observation: RetryRelay,
    ) -> RetryRelay {
        let done = CancellationToken::new();
        let server_done = Notify::new();
        let proxy = self.proxy_addr;
        let socks = Socks5UdpAssociation::connect(&proxy.ip().to_string(), proxy.port())
            .await
            .unwrap();
        let bridge = &self.bridge;
        let target = self.origin_addr;
        let (_, _, _, evidence) = tokio::join!(
            request_and_finish(endpoint, bridge, target, &done, &server_done),
            serve_retry(origin, self.relay_addr, RESPONSE, &server_done),
            bridge_socks(bridge, self.client_addr, &socks, target, &done),
            observe(self.relay, target, observation, &done),
        );
        evidence
    }
}

#[path = "http3_retry/tokens.rs"]
mod tokens;
use tokens::*;

#[path = "http3_retry/transport.rs"]
mod transport;
pub(super) use transport::{client, client_configured, get};

fn received_datagram(
    received: std::io::Result<(usize, SocketAddr)>,
    copy_forwarded: bool,
) -> Option<(usize, SocketAddr)> {
    match received {
        Ok(received) => Some(received),
        Err(error) if error.kind() == ErrorKind::ConnectionReset && copy_forwarded => None,
        Err(error) => panic!("Retry relay receive failed: {error}"),
    }
}
