use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::super::quic_relay::bridge_socks_observed;
use super::{
    Process, Socks5UdpAssociation, SocksDestination, binding_exchange, binding_packet,
    encode_udp_datagram, replace_config,
};

#[path = "srtp_fixture.rs"]
mod srtp_fixture;

use srtp_fixture::{Role, protect, unprotect};

const LOOPBACK: &str = "127.0.0.1";
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(20);

async fn relay_dtls(
    origin: &UdpSocket,
    backend: &UdpSocket,
    stun_peer: SocketAddr,
    done: &CancellationToken,
) {
    check_endpoints(origin, backend, stun_peer);
    let mut incoming = [0; 4096];
    let mut reply = [0; 4096];
    let mut server_replied = false;
    loop {
        tokio::select! {
            biased;
            _ = done.cancelled() => return,
            received = origin.recv_from(&mut incoming) => {
                let length = checked_length(received, stun_peer);
                send_to_dtls_backend(backend, &incoming[..length], server_replied).await;
            }
            received = backend.recv(&mut reply) => {
                forward_dtls_reply(received, &reply, origin, stun_peer, &mut server_replied).await;
            }
        }
    }
}

fn check_endpoints(origin: &UdpSocket, backend: &UdpSocket, stun_peer: std::net::SocketAddr) {
    assert!(origin.local_addr().unwrap().ip().is_loopback());
    assert!(backend.peer_addr().unwrap().ip().is_loopback());
    assert!(stun_peer.ip().is_loopback());
}

async fn send_to_dtls_backend(backend: &UdpSocket, packet: &[u8], server_replied: bool) {
    assert!(matches!(packet, [20..=24, 0xfe, 0xff | 0xfd, ..]));
    if let Some(sent) = startup_udp_result(backend.send(packet).await, server_replied) {
        assert_eq!(sent, packet.len());
    }
}

fn startup_udp_result(result: io::Result<usize>, server_replied: bool) -> Option<usize> {
    // The OpenSSL process may bind after the client's first DTLS flight.
    // The client retransmits within the outer deadline.
    match result {
        Err(ref error)
            if !server_replied
                && matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) =>
        {
            None
        }
        result => Some(result.expect("exchange DTLS with the owned server")),
    }
}

async fn receive_media(socket: &UdpSocket, sender: SocketAddr, prefix: &[u8]) -> Vec<u8> {
    let mut buffer = [0; 4096];
    loop {
        let (length, source) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(source, sender, "SRTP must use the existing UDP tuple");
        let packet = buffer[..length]
            .strip_prefix(prefix)
            .expect("exact UDP target in the SOCKS response");
        if !matches!(packet, [20..=24, 0xfe, 0xff | 0xfd, ..]) {
            return packet.to_vec();
        }
        // A final DTLS record accepted before stopping the bridge may still be queued.
    }
}

async fn exchange_srtp(
    origin: &UdpSocket,
    association: &Socks5UdpAssociation,
    peer: SocketAddr,
    client_export: &KeyMaterial,
    server_export: &KeyMaterial,
) {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let header = encode_udp_datagram(&target, &[]).unwrap();
    let protected = protect(client_export, Role::Client, CLIENT_HEADER, CLIENT_MEDIA);
    send_protected(association, &target, &protected).await;
    check_client_media(origin, peer, server_export, protected).await;

    let protected = protect(server_export, Role::Server, SERVER_HEADER, SERVER_MEDIA);
    assert_eq!(
        origin.send_to(&protected, peer).await.unwrap(),
        protected.len()
    );
    check_server_media(association, &header, client_export, protected).await;
}

async fn send_protected(
    association: &Socks5UdpAssociation,
    target: &SocksDestination,
    protected: &[u8],
) {
    let request = encode_udp_datagram(target, protected).unwrap();
    let sent = association
        .socket()
        .send_to(&request, association.relay_addr())
        .await
        .unwrap();
    assert_eq!(sent, request.len());
}

async fn check_client_media(
    origin: &UdpSocket,
    peer: std::net::SocketAddr,
    server_export: &KeyMaterial,
    protected: Vec<u8>,
) {
    let received = receive_media(origin, peer, &[]).await;
    assert!(
        received == protected,
        "SOCKS egress changed the client SRTP datagram"
    );
    let plaintext = unprotect(server_export, Role::Client, &received)
        .expect("server authenticates the client SRTP datagram");
    assert!(
        plaintext.0 == CLIENT_HEADER && plaintext.1 == CLIENT_MEDIA,
        "server recovered different client media"
    );
}

async fn check_server_media(
    association: &Socks5UdpAssociation,
    header: &[u8],
    client_export: &KeyMaterial,
    protected: Vec<u8>,
) {
    let received = receive_media(association.socket(), association.relay_addr(), header).await;
    assert!(
        received == protected,
        "SOCKS ingress changed the server SRTP datagram"
    );
    let plaintext = unprotect(client_export, Role::Server, &received)
        .expect("client authenticates the server SRTP datagram");
    assert!(
        plaintext.0 == SERVER_HEADER && plaintext.1 == SERVER_MEDIA,
        "client recovered different server media"
    );
}

async fn assert_unclassified_dtls_is_blocked(
    origin: &UdpSocket,
    proxy: SocketAddr,
    admitted_peer: SocketAddr,
    first_dtls: &[u8],
) {
    let fresh = Socks5UdpAssociation::connect(LOOPBACK, proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let packet = encode_udp_datagram(&target, first_dtls).unwrap();
    assert_eq!(
        fresh
            .socket()
            .send_to(&packet, fresh.relay_addr())
            .await
            .unwrap(),
        packet.len(),
    );
    assert_only_admitted(origin, admitted_peer).await;
}

async fn assert_only_admitted(origin: &UdpSocket, admitted_peer: std::net::SocketAddr) {
    let mut pending = [0; 4096];
    assert!(
        timeout(Duration::from_millis(300), async {
            loop {
                let (_, sender) = origin.recv_from(&mut pending).await.unwrap();
                assert_eq!(
                    sender, admitted_peer,
                    "fresh association bypassed the catch-all rule"
                );
            }
        })
        .await
        .is_err()
    );
}

#[tokio::test]
#[ignore = "requires an explicit absolute BLAZECORE_TEST_OPENSSL path to OpenSSL 3"]
async fn anti_dpi_stun_binding_keeps_one_flow_for_verified_dtls_srtp() {
    let executable = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_OPENSSL").expect("set BLAZECORE_TEST_OPENSSL"),
    );
    assert!(executable.is_absolute() && executable.is_file());

    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = write_identity(&dir);
    let (proxy, _core) = start_proxy(&dir).await;

    timeout(EXCHANGE_TIMEOUT, async {
        let session = Session::connect(&executable, &cert_path, &key_path, proxy).await;
        session.exchange(proxy).await;
    })
    .await
    .expect("STUN, certificate-verified DTLS and SRTP on one SOCKS association");
}

fn write_identity(dir: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

async fn start_proxy(dir: &tempfile::TempDir) -> (SocketAddr, Process) {
    let reservation = std::net::TcpListener::bind((LOOPBACK, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = stun_config(proxy);
    let config_path = dir.path().join("config.json");
    replace_config(&config_path, &config);
    drop(reservation);
    let mut core = Process::start(&config_path, &["--no-reload"]);
    core.wait_for("Servers ready").await;
    (proxy, core)
}

const CLIENT_HEADER: [u8; 12] = [0x80, 96, 0, 1, 0, 0, 0, 5, 0x11, 0x22, 0x33, 0x44];
const SERVER_HEADER: [u8; 12] = [0x80, 97, 0, 2, 0, 0, 0, 9, 0x55, 0x66, 0x77, 0x88];
const CLIENT_MEDIA: &[u8] = b"client test media";
const SERVER_MEDIA: &[u8] = b"server test media";

fn stun_config(proxy: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "binding": {"strategy": "stun_binding_repeat", "repeat_copies": 2}
        }}},
        {"client_group": "stun-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"stun": "binding", "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"protocol": "stun"}, "client_chain": "stun-direct"},
            {"conditions": {"any_destination": true}, "action": "block"}
        ]}
    ])
}

struct Session {
    origin: UdpSocket,
    association: Socks5UdpAssociation,
    stun_peer: SocketAddr,
    backend: UdpSocket,
    client_bridge: UdpSocket,
    client_addr: SocketAddr,
    client: Child,
    server: Child,
}
impl Session {
    async fn connect(
        executable: &Path,
        cert_path: &Path,
        key_path: &Path,
        proxy: SocketAddr,
    ) -> Self {
        let origin = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let backend = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let client_bridge = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let server_reservation = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let client_reservation = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let server_addr = server_reservation.local_addr().unwrap();

        drop(server_reservation);
        let server = start_server(executable, server_addr, cert_path, key_path);
        backend.connect(server_addr).await.unwrap();
        Self::admit(
            executable,
            cert_path,
            proxy,
            (origin, backend, client_bridge),
            (client_reservation, server),
        )
        .await
    }
    async fn admit(
        executable: &Path,
        cert_path: &Path,
        proxy: SocketAddr,
        (origin, backend, client_bridge): (UdpSocket, UdpSocket, UdpSocket),
        (client_reservation, server): (std::net::UdpSocket, Child),
    ) -> Self {
        let client_addr = client_reservation.local_addr().unwrap();
        let (association, stun_peer) = Self::bind_stun(proxy, &origin).await;
        drop(client_reservation);
        let bridge_addr = client_bridge.local_addr().unwrap();
        let client = start_client(executable, client_addr, bridge_addr, cert_path);
        Self {
            origin,
            association,
            stun_peer,
            backend,
            client_bridge,
            client_addr,
            client,
            server,
        }
    }

    async fn bind_stun(
        proxy: std::net::SocketAddr,
        origin: &tokio::net::UdpSocket,
    ) -> (Socks5UdpAssociation, SocketAddr) {
        let association = Socks5UdpAssociation::connect(LOOPBACK, proxy.port())
            .await
            .unwrap();
        let binding = binding_packet(0x0001, b"binding-dtls");
        let stun_peer = binding_exchange(origin, &association, &binding, 3).await;
        (association, stun_peer)
    }
    async fn negotiate(&mut self) -> (KeyMaterial, KeyMaterial, Vec<u8>) {
        let done = CancellationToken::new();
        let mut first_dtls = None;
        let (_, _, (client_export, server_export)) = tokio::join!(
            bridge_socks_observed(
                (&self.client_bridge, self.client_addr),
                &self.association,
                self.origin.local_addr().unwrap(),
                &done,
                |packet| {
                    first_dtls.get_or_insert_with(|| packet.to_vec());
                }
            ),
            relay_dtls(&self.origin, &self.backend, self.stun_peer, &done),
            roundtrip(&mut self.client, &mut self.server, &done),
        );
        (client_export, server_export, first_dtls.unwrap())
    }
    async fn exchange(mut self, proxy: SocketAddr) {
        let (client_export, server_export, first_dtls) = self.negotiate().await;
        self.client.kill().await.unwrap();
        self.server.kill().await.unwrap();
        check_media(
            &self.origin,
            &self.association,
            self.stun_peer,
            (client_export, server_export),
            (proxy, first_dtls),
        )
        .await;
    }
}
async fn check_media(
    origin: &UdpSocket,
    association: &Socks5UdpAssociation,
    stun_peer: SocketAddr,
    (client_export, server_export): (KeyMaterial, KeyMaterial),
    (proxy, first_dtls): (SocketAddr, Vec<u8>),
) {
    exchange_srtp(
        origin,
        association,
        stun_peer,
        &client_export,
        &server_export,
    )
    .await;
    assert_unclassified_dtls_is_blocked(origin, proxy, stun_peer, &first_dtls).await;
}

#[path = "stun_dtls/openssl.rs"]
mod openssl;
use openssl::*;

fn checked_length(received: io::Result<(usize, SocketAddr)>, stun_peer: SocketAddr) -> usize {
    let (length, peer) = received.unwrap();
    assert_eq!(
        peer, stun_peer,
        "STUN and DTLS use the same native Direct socket"
    );
    length
}

type KeyMaterial = [u8; 56];

async fn forward_dtls_reply(
    received: io::Result<usize>,
    reply: &[u8],
    origin: &UdpSocket,
    stun_peer: SocketAddr,
    server_replied: &mut bool,
) {
    if let Some(length) = startup_udp_result(received, *server_replied) {
        *server_replied = true;
        assert_eq!(
            origin.send_to(&reply[..length], stun_peer).await.unwrap(),
            length
        );
    }
}
