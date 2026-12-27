use std::{
    io,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use blazecore_test_support::process::ProcessGuard;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const USER: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";
const LIMIT: Duration = Duration::from_secs(10);

#[path = "vless_encryption/benchmarks.rs"]
mod benchmarks;
#[path = "vless_encryption/chained.rs"]
mod chained;
#[path = "vless_encryption/composition.rs"]
mod composition;
#[path = "vless_encryption/legacy.rs"]
mod legacy;
#[path = "vless_encryption/lifecycle.rs"]
mod lifecycle;
#[path = "vless_encryption/sudoku_mask.rs"]
mod sudoku_mask;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    BlazeCore,
    Xray,
    Mihomo,
    SingBox,
}

impl Kind {
    fn binary(self) -> PathBuf {
        match self {
            Self::BlazeCore => std::env::var_os("BLAZECORE_TEST_BLAZECORE_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_blazecore").into()),
            Self::Xray => std::env::var_os("XRAY_BINARY")
                .expect("XRAY_BINARY must name the pinned Xray binary; no silent skips")
                .into(),
            Self::Mihomo => std::env::var_os("MIHOMO_BINARY")
                .expect("MIHOMO_BINARY must name the pinned Mihomo binary; no silent skips")
                .into(),
            Self::SingBox => {
                std::env::var_os("BLAZECORE_TEST_SING_BOX_BIN").expect(
                    "BLAZECORE_TEST_SING_BOX_BIN must name the pinned sing-box binary; no silent skips",
                );
                blazecore_test_support::process::find_singbox_binary().unwrap()
            }
        }
    }
}

struct Task(JoinHandle<()>);
impl Task {
    async fn stop(&mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Peer {
    process: ProcessGuard,
    directory: tempfile::TempDir,
}
impl Peer {
    fn logs(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("peer.log")).unwrap_or_default()
    }

    fn assert_handshakes(&self, expected: &[&str]) {
        let logs = self.logs();
        let actual: Vec<_> = logs
            .lines()
            .filter_map(|line| {
                let (_, handshake) = line
                    .split_once("VLESS encryption client: ")
                    .or_else(|| line.split_once("VLESS encryption server: "))?;
                handshake.strip_suffix(" handshake")
            })
            .collect();
        assert_eq!(actual, expected, "{logs}");
    }
}

fn pair_logs(client: &Peer, server: &Peer) -> String {
    format!("client: {}\nserver: {}", client.logs(), server.logs())
}

fn peer_roles(peer: Kind, peer_is_client: bool) -> (Kind, Kind) {
    if peer_is_client {
        (Kind::BlazeCore, peer)
    } else {
        (peer, Kind::BlazeCore)
    }
}

type PortReservation = (std::net::TcpListener, std::net::UdpSocket);

struct PeerPort {
    port: u16,
    reservation: Option<PortReservation>,
}

static PEER_PORTS: Mutex<Vec<PeerPort>> = Mutex::new(Vec::new());

#[tokio::test]
async fn allocated_peer_ports_are_not_reused_after_reservations_are_released() {
    let mut ports = std::collections::HashSet::new();
    for _ in 0..512 {
        let port = free_port().await;
        assert!(ports.insert(port));
        drop(take_port_reservation(port).unwrap());
    }
}

#[tokio::test]
async fn allocated_peer_ports_stay_reserved_during_readiness_setup() {
    let port = free_port().await;
    let other_port = free_port().await;
    let (target, _, mut task) = echo().await;
    assert_ne!(port, target);
    assert_ne!(other_port, target);
    assert_reserved(port);
    drop(take_port_reservation(port).unwrap());
    let _peer = reserve_peer_port(port).await.unwrap();
    assert_eq!(
        std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, other_port))
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrInUse
    );
    drop(take_port_reservation(other_port).unwrap());
    task.stop().await;
}

fn assert_reserved(port: u16) {
    let address = (std::net::Ipv4Addr::UNSPECIFIED, port);
    assert_eq!(
        std::net::TcpListener::bind(address).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(
        std::net::UdpSocket::bind(address).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
}

fn credentials(mode: &str, auth: &[&str]) -> (String, String, usize) {
    let settings = generate_credentials(mode, auth);
    let unpadded = |name: &str| {
        let mut fields: Vec<_> = settings[name].as_str().unwrap().split('.').collect();
        fields.insert(3, "100-35-35");
        fields.join(".")
    };
    let relay_len = auth
        .iter()
        .map(|key| if *key == "x25519" { 32 } else { 1088 })
        .sum::<usize>()
        + 32 * (auth.len() - 1);
    (
        unpadded("encryption"),
        unpadded("decryption"),
        16 + relay_len + 18 + 1232,
    )
}

fn generate_credentials(mode: &str, auth: &[&str]) -> serde_yaml::Value {
    let mut command = Command::new(Kind::BlazeCore.binary());
    command.args(["generate-vless-encryption", "--mode", mode]);
    for key in auth {
        command.args(["--auth", key]);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_yaml::from_slice(&output.stdout).unwrap()
}

type Captures = Arc<Mutex<Vec<Vec<u8>>>>;

#[tokio::test]
async fn default_and_gapped_padding_preserve_payloads() {
    sessions::gapped().await
}

#[tokio::test]
async fn xray_fresh_resumed_matrix() {
    for client in [false, true] {
        for mode in ["native", "xorpub", "random"] {
            session_modes(Kind::Xray, client, mode).await;
        }
    }
}

#[tokio::test]
async fn mihomo_fresh_resumed_matrix() {
    for client in [false, true] {
        for mode in ["native", "xorpub", "random"] {
            session_modes(Kind::Mihomo, client, mode).await;
        }
    }
}

#[tokio::test]
async fn mixed_and_repeated_key_chains() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for client in [false, true] {
            for auth in [
                &["x25519", "mlkem768"][..],
                &["mlkem768", "mlkem768"][..],
                &["x25519", "x25519"][..],
            ] {
                run_case(
                    peer,
                    SessionOptions {
                        peer_client: client,
                        vision: true,
                    },
                    "random",
                    auth,
                )
                .await;
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Transport {
    Raw,
    Tls,
    Websocket,
    Wss,
    Xhttp,
    XhttpMode {
        version: &'static str,
        mode: &'static str,
    },
    Quic,
    Reality,
}

fn blazecore_protocol_mut(config: &mut Value, server: bool) -> &mut Value {
    if server {
        &mut config[0]["protocol"]
    } else {
        &mut config[0]["rules"][0]["client_chain"]["protocol"]
    }
}

fn xray_endpoint_mut(config: &mut Value, server: bool) -> &mut Value {
    if server {
        &mut config["inbounds"][0]
    } else {
        &mut config["outbounds"][0]
    }
}

fn reality_keys() -> (String, String) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    let private = [42; 32];
    let public =
        aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, &private)
            .unwrap()
            .compute_public_key()
            .unwrap();
    (
        URL_SAFE_NO_PAD.encode(private),
        URL_SAFE_NO_PAD.encode(public.as_ref()),
    )
}

#[tokio::test]
async fn native_vision_direct_preserves_outer_transports() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for client in [false, true] {
            direct_transports(peer, client).await;
            direct_case(
                peer,
                DirectOptions {
                    peer_client: client,
                    tls12: true,
                },
                Transport::Raw,
                "native",
            )
            .await;
        }
    }
}

#[tokio::test]
async fn native_vision_direct_preserves_xhttp_and_reality() {
    for client in [false, true] {
        for transport in [Transport::Xhttp, Transport::Reality] {
            for mode in ["native", "random"] {
                direct_case(
                    Kind::Xray,
                    DirectOptions {
                        peer_client: client,
                        tls12: false,
                    },
                    transport,
                    mode,
                )
                .await;
            }
        }
    }
}

#[tokio::test]
async fn peer_clients_recover_after_ticket_capacity_and_server_restart() {
    tickets::recover().await
}

#[tokio::test]
async fn fresh_only_and_zero_lifetime_never_resume() {
    tickets::fresh_only().await
}

#[tokio::test]
async fn native_h2mux_preserves_concurrent_connections() {
    tickets::h2mux().await
}

#[tokio::test]
async fn wrong_uuid_and_key_order_have_no_destination_side_effects() {
    tickets::wrong_credentials().await
}

#[tokio::test]
async fn encrypted_command_two_and_xudp_roundtrip_multiple_destinations() {
    tickets::udp().await
}

#[derive(Clone, Copy)]
struct SessionOptions {
    peer_client: bool,
    vision: bool,
}

#[derive(Clone, Copy)]
struct Cover<'a> {
    cert: &'a str,
    key: &'a str,
    cover_port: u16,
}

#[derive(Clone, Copy)]
struct DirectOptions {
    peer_client: bool,
    tls12: bool,
}

#[path = "vless_encryption/startup.rs"]
mod startup;
use startup::*;

#[path = "vless_encryption/streams.rs"]
mod streams;
use streams::*;

#[path = "vless_encryption/transport.rs"]
mod transport;
use transport::*;

#[path = "vless_encryption/config.rs"]
mod config;
use config::*;

async fn start_server(kind: Kind, decryption: &str, vision: bool) -> (u16, Peer) {
    let port = free_port().await;
    let server = start(kind, port, server_config(kind, port, decryption, vision)).await;
    (port, server)
}
async fn start_client(kind: Kind, server_port: u16, encryption: &str, vision: bool) -> (u16, Peer) {
    let port = free_port().await;
    let client = start(
        kind,
        port,
        client_config(kind, port, server_port, encryption, vision),
    )
    .await;
    (port, client)
}

struct Padding {
    encryption: String,
    decryption: String,
    gap: bool,
}

#[path = "vless_encryption/direct.rs"]
mod direct;
use direct::*;

#[path = "vless_encryption/tickets.rs"]
mod tickets;

#[path = "vless_encryption/sessions.rs"]
mod sessions;
use sessions::run_case;
use sessions::session_modes;
