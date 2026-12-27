use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    time::Duration,
};

use blazecore_test_support::{
    process::ProcessGuard,
    test_fixture::{generate_reality_keypair, start_blazecore_server},
    xray,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
const XHTTP_PATH: &str = "/tunnel%2Freserved?test=a%2Bb";
pub const POST_BYTES: usize = 32 * 1024;
pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    BlazeCore,
    #[cfg(feature = "optional-peer-tests")]
    Xray,
}

#[derive(Clone, Copy)]
pub struct Case<'a> {
    pub peer: Peer,
    pub blazecore_client: bool,
    pub protocol: &'a str,
    pub version: &'a str,
    pub mode: &'a str,
}

#[cfg(feature = "optional-peer-tests")]
impl Case<'_> {
    fn xray_reference() -> Self {
        Self {
            peer: Peer::Xray,
            blazecore_client: true,
            protocol: "vless",
            version: "h2",
            mode: "packet-up",
        }
    }
    fn alpn(&self) -> &str {
        match self.version {
            "h1" | "plain" => "http/1.1",
            "h3" => "h3",
            _ => "h2",
        }
    }
}

pub fn port() -> u16 {
    PortReservation::new().unwrap().port()
}

struct PortReservation {
    tcp: TcpListener,
    _udp: UdpSocket,
}

impl PortReservation {
    fn new() -> io::Result<Self> {
        static USED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<u16>>> =
            std::sync::LazyLock::new(Default::default);
        for _ in 0..128 {
            let tcp = TcpListener::bind("0.0.0.0:0")?;
            let port = tcp.local_addr()?.port();
            let udp = match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(udp) => udp,
                Err(error) if udp_port_unavailable(&error) => continue,
                Err(error) => return Err(error),
            };
            if USED.lock().unwrap().insert(port) {
                return Ok(Self { tcp, _udp: udp });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "could not reserve a shared TCP and UDP port after 128 attempts",
        ))
    }

    fn port(&self) -> u16 {
        self.tcp.local_addr().unwrap().port()
    }
}

fn udp_port_unavailable(error: &io::Error) -> bool {
    // Windows can assign a TCP port that falls in a UDP-only excluded range.
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEACCES) {
        return true;
    }
    error.kind() == io::ErrorKind::AddrInUse
}

async fn wait_blazecore_ready(process: &mut ProcessGuard, port: u16) -> io::Result<()> {
    let address = ([127, 0, 0, 1], port).into();
    let readiness = xray::wait_socks(address);
    tokio::pin!(readiness);
    let mut poll = tokio::time::interval(Duration::from_millis(20));
    loop {
        tokio::select! {
            _ = poll.tick() => {
                check_running(process, address)?;
            }
            _result = &mut readiness => {
                return _result.map_err(|error| io::Error::new(
                    error.kind(), format!("BlazeCore SOCKS readiness at {address}: {error}")
                ));
            }
        }
    }
}

pub struct Fixture {
    pub post_bytes: usize,
    pub post_interval_ms: u64,
    pub latency_ms: u64,
    pub server_request_limit: Option<usize>,
    pub server_packet_timeout_secs: Option<u64>,
    pub h2_window_bytes: Option<usize>,
    pub matching_headers: Option<Value>,
    pub metadata: serde_json::Map<String, Value>,
    pub quic_params: Option<Value>,
    #[cfg(feature = "optional-peer-tests")]
    pub xray_quic_params: Option<Value>,
    pub pressure: bool,
    pub(super) destination_ready: u16,
    target: Target,
    tls: TlsFiles,
}

pub struct Pair {
    pub socks: SocketAddr,
    _blazecore: Option<(ProcessGuard, tempfile::NamedTempFile)>,
    _xray: Option<xray::Peer>,
    _reference: Option<xray::Peer>,
    _relay: Option<LatencyRelay>,
}

#[cfg(feature = "optional-peer-tests")]
impl Pair {
    pub fn pids(&self) -> Vec<u32> {
        self._blazecore
            .iter()
            .map(|process| process.0.id())
            .chain(self._xray.iter().map(xray::Peer::id))
            .chain(self._reference.iter().map(xray::Peer::id))
            .collect()
    }
}

impl Fixture {
    #[cfg(feature = "optional-peer-tests")]
    pub(super) fn download_tls_acceptor(&self) -> Result<tokio_rustls::TlsAcceptor> {
        Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
            self.download_tls_config(b"h2")?,
        )))
    }

    #[cfg(feature = "optional-peer-tests")]
    pub(super) fn download_quic_endpoint(&self) -> Result<quinn::Endpoint> {
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(self.download_tls_config(b"h3")?)?;
        let server = quinn::ServerConfig::with_crypto(std::sync::Arc::new(crypto));
        Ok(quinn::Endpoint::server(server, "127.0.0.1:0".parse()?)?)
    }

    #[cfg(feature = "optional-peer-tests")]
    fn download_tls_config(&self, alpn: &[u8]) -> Result<rustls::ServerConfig> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let cert = CertificateDer::from_pem_file(&self.tls.cert)?;
        let key = PrivateKeyDer::from_pem_file(&self.tls.key)?;
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)?;
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }

    pub async fn new() -> Result<Self> {
        let tls = tls_files()?;
        let (target, destination_ready) = start_target(&tls).await?;
        Ok(Self::with_target(tls, target, destination_ready))
    }

    pub async fn start(&self, case: Case<'_>) -> Result<Pair> {
        self.start_with_client_patch(case, |_| {}).await
    }
    pub async fn start_with_client_patch(
        &self,
        case: Case<'_>,
        patch: impl FnOnce(&mut Value),
    ) -> Result<Pair> {
        xray::wait_socks(([127, 0, 0, 1], self.destination_ready).into()).await?;
        let (ports, client_remote, relay) = Reservations::allocate(&case, self.latency_ms).await?;
        let remote = ports.remote.port();
        let (blazecore_config, peer_config) = self.client_patched_configs(
            &case,
            (remote, client_remote),
            (ports.socks.port(), ports.ready.port()),
            patch,
        )?;
        let pair = ports.launch(&case, &blazecore_config, relay).await?;
        #[cfg(feature = "optional-peer-tests")]
        let pair = attach_peer(pair, &case, remote, peer_config).await?;
        #[cfg(not(feature = "optional-peer-tests"))]
        drop(peer_config);
        Self::wait_pair(pair, &case).await
    }

    async fn wait_pair(pair: Pair, case: &Case<'_>) -> Result<Pair> {
        xray::wait_socks(pair.socks).await.map_err(|error| {
            io::Error::other(format!(
                "{:?} {} {}: {error}",
                case.peer, case.version, case.mode
            ))
        })?;
        Ok(pair)
    }

    #[cfg(feature = "optional-peer-tests")]
    pub async fn start_xray_reference(&self) -> Result<Pair> {
        let remote_reservation = PortReservation::new()?;
        let remote = remote_reservation.port();
        let socks_reservation = PortReservation::new()?;
        let socks_port = socks_reservation.port();
        let (client_remote, relay) = LatencyRelay::start(remote, self.latency_ms).await?;
        let mut case = Case::xray_reference();
        let server = self
            .reference_server(&case, remote_reservation, socks_port)
            .await?;
        case.blazecore_client = false;
        let client_config = self.xray_config(&case, client_remote, socks_port);
        drop(socks_reservation);
        let client = xray::start(client_config).await?;
        Self::reference_pair(socks_port, client, server, relay).await
    }

    #[cfg(feature = "optional-peer-tests")]
    async fn reference_pair(
        socks_port: u16,
        client: xray::Peer,
        server: xray::Peer,
        relay: Option<LatencyRelay>,
    ) -> Result<Pair> {
        let socks = ([127, 0, 0, 1], socks_port).into();
        xray::wait_socks(socks).await?;
        Ok(Pair {
            socks,
            _blazecore: None,
            _xray: Some(client),
            _reference: Some(server),
            _relay: relay,
        })
    }

    #[cfg(feature = "optional-peer-tests")]
    async fn reference_server(
        &self,
        case: &Case<'_>,
        remote_reservation: PortReservation,
        socks_port: u16,
    ) -> Result<xray::Peer> {
        let remote = remote_reservation.port();
        let server_config = self.xray_config(case, remote, socks_port);
        drop(remote_reservation);
        let mut server = xray::start(server_config).await?;
        server
            .wait_tcp_listener(([127, 0, 0, 1], remote).into())
            .await?;
        Ok(server)
    }
}

pub fn blazecore_xhttp(endpoint: &mut Value) -> &mut Value {
    let protocol = &mut endpoint["protocol"];
    if protocol["type"] == "xhttp" {
        protocol
    } else {
        &mut protocol["protocol"]
    }
}

#[cfg(test)]
#[path = "xhttp_fixture/startup_tests.rs"]
mod startup_tests;

fn check_running(process: &mut ProcessGuard, address: SocketAddr) -> io::Result<()> {
    if let Some(status) = process.try_wait()? {
        return Err(io::Error::other(format!(
            "BlazeCore PID {} exited before SOCKS readiness at {address}: {status}",
            process.id()
        )));
    }
    Ok(())
}

struct TlsFiles {
    cert: PathBuf,
    key: PathBuf,
    #[cfg(feature = "optional-peer-tests")]
    pin: String,
    _files: tempfile::TempDir,
}
struct Target {
    private_key: String,
    public_key: String,
    destination: u16,
    _destination: (ProcessGuard, tempfile::NamedTempFile),
}
fn tls_files() -> Result<TlsFiles> {
    // REALITY's combined-flight mimicry needs an encrypted flight over 512 bytes.
    let names: Vec<String> = std::iter::once("localhost".into())
        .chain((0..40).map(|i| format!("fixture-{i}.local.test")))
        .collect();
    let certificate = rcgen::generate_simple_self_signed(names)?;
    #[cfg(feature = "optional-peer-tests")]
    let pin = certificate_pin(certificate.cert.der());
    let files = tempfile::tempdir()?;
    let cert = files.path().join("cert.pem");
    let key = files.path().join("key.pem");
    std::fs::write(&cert, certificate.cert.pem())?;
    std::fs::write(&key, certificate.signing_key.serialize_pem())?;
    Ok(TlsFiles {
        cert,
        key,
        #[cfg(feature = "optional-peer-tests")]
        pin,
        _files: files,
    })
}
async fn start_target(tls: &TlsFiles) -> Result<(Target, u16)> {
    let (private_key, public_key) = generate_reality_keypair();
    let destination_reservation = PortReservation::new()?;
    let readiness_reservation = PortReservation::new()?;
    let destination = destination_reservation.port();
    let destination_ready = readiness_reservation.port();
    let config = target_config(tls, destination, destination_ready)?;
    // Keep ports reserved through config construction; callers may bind new
    // destinations as soon as this constructor returns.
    drop((destination_reservation, readiness_reservation));
    let mut server = start_blazecore_server(&config)?;
    wait_blazecore_ready(&mut server.0, destination_ready).await?;
    Ok((
        Target {
            private_key,
            public_key,
            destination,
            _destination: server,
        },
        destination_ready,
    ))
}
impl Fixture {
    fn with_target(tls: TlsFiles, target: Target, destination_ready: u16) -> Self {
        Self {
            post_bytes: POST_BYTES,
            post_interval_ms: 1,
            latency_ms: 0,
            server_request_limit: None,
            server_packet_timeout_secs: None,
            h2_window_bytes: None,
            matching_headers: None,
            metadata: serde_json::Map::new(),
            quic_params: None,
            #[cfg(feature = "optional-peer-tests")]
            xray_quic_params: None,
            pressure: false,
            tls,
            target,
            destination_ready,
        }
    }
}

#[path = "xhttp_fixture/config.rs"]
mod config;

#[path = "xhttp_fixture/relay.rs"]
mod relay;
use relay::LatencyRelay;

struct Reservations {
    remote: PortReservation,
    socks: PortReservation,
    ready: PortReservation,
}
type RelayAllocation = (Reservations, u16, Option<LatencyRelay>);

impl Reservations {
    async fn allocate(case: &Case<'_>, latency_ms: u64) -> Result<RelayAllocation> {
        let remote_reservation = PortReservation::new()?;
        let remote = remote_reservation.port();
        assert!(
            case.version != "h3" || latency_ms == 0,
            "latency relay is TCP-only"
        );
        assert!(
            case.peer != Peer::BlazeCore || latency_ms == 0,
            "latency qualification requires a separate peer process"
        );
        let (client_remote, relay) = LatencyRelay::start(remote, latency_ms).await?;
        let ports = Self {
            remote: remote_reservation,
            socks: PortReservation::new()?,
            ready: PortReservation::new()?,
        };
        Ok((ports, client_remote, relay))
    }
    fn handoff(self, case: &Case<'_>) -> (Option<PortReservation>, Option<PortReservation>) {
        let remote = (case.blazecore_client && case.peer != Peer::BlazeCore).then_some(self.remote);
        let socks = (!case.blazecore_client).then_some(self.socks);
        drop(self.ready);
        (remote, socks)
    }
    fn readiness_port(&self, case: &Case<'_>, socks_port: u16) -> u16 {
        if case.blazecore_client {
            socks_port
        } else {
            self.ready.port()
        }
    }
    async fn launch(
        self,
        case: &Case<'_>,
        config: &str,
        relay: Option<LatencyRelay>,
    ) -> Result<Pair> {
        let socks_port = self.socks.port();
        let socks = ([127, 0, 0, 1], socks_port).into();
        let readiness = self.readiness_port(case, socks_port);
        let remaining = self.handoff(case);
        let mut blazecore = start_blazecore_server(config)?;
        wait_blazecore_ready(&mut blazecore.0, readiness).await?;

        let pair = Pair {
            socks,
            _blazecore: Some(blazecore),
            _xray: None,
            _reference: None,
            _relay: relay,
        };
        drop(remaining);
        Ok(pair)
    }
}
#[cfg(feature = "optional-peer-tests")]
async fn attach_peer(pair: Pair, case: &Case<'_>, remote: u16, peer_config: Value) -> Result<Pair> {
    let pair = match case.peer {
        Peer::BlazeCore => pair,
        Peer::Xray => {
            let mut xray = xray::start(peer_config).await?;
            // Xray's SOCKS readiness listener can accept before its XHTTP listener starts.
            if case.blazecore_client && case.version != "h3" {
                xray.wait_tcp_listener(([127, 0, 0, 1], remote).into())
                    .await?;
            }
            Pair {
                _xray: Some(xray),
                ..pair
            }
        }
    };
    Ok(pair)
}

#[cfg(feature = "optional-peer-tests")]
fn certificate_pin(der: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn target_config(
    tls: &TlsFiles,
    destination: u16,
    destination_ready: u16,
) -> serde_json::Result<String> {
    serde_json::to_string(&json!([
        {"address":format!("0.0.0.0:{destination}"),"protocol":{"type":"tls","default_target":{
            "cert":tls.cert,"key":tls.key,"key_exchange_groups":["X25519MLKEM768"],
            "alpn_protocols":["h2","http/1.1"],"protocol":{"type":"http"}
        }}},
        {"address":format!("0.0.0.0:{destination_ready}"),"protocol":{"type":"socks"}}
    ]))
}
