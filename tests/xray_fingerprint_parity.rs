#[path = "xray_fingerprint_parity/wire.rs"]
mod wire;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use wire::*;

use blazecore_test_support::{
    certs::generate_test_cert_files,
    process::ProcessGuard,
    test_servers::start_tcp_stream_echo_server,
    xray::{connect, wait_socks},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const FIXTURE: &str = include_str!("fixtures/xray/v26.11.9-fingerprints.json");
const USER_ID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";
const TIMEOUT: Duration = Duration::from_secs(5);
const ECHO_TIMEOUT: Duration = Duration::from_secs(12);
const EMPTY_PSK: &str = "tls: empty psk detected";
const RANDOMIZED: [&str; 5] = [
    "randomized",
    "randomizednoalpn",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
];

#[test]
fn chrome_quic_client_hello_uses_the_reference_shape_and_live_parameters() {
    let config = chrome_config();
    let params = [0x0f, 0x00];
    let mut connection = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        "localhost".try_into().unwrap(),
        params.to_vec(),
    )
    .unwrap();
    let mut wire = Vec::new();
    let _ = connection.write_hs(&mut wire);
    check_chrome_shape(&wire);
    assert_eq!(hello_extension(&wire, 57).unwrap(), params);
    assert_eq!(hello_extension(&wire, 27).unwrap(), [2, 0, 2]);
    assert_eq!(
        hello_extension(&wire, 17613).unwrap(),
        hello_extension(&wire, 16).unwrap()
    );
}

fn chrome_config() -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec(), b"h3-29".to_vec()];
    rustls::client::ClientHelloProfile::chrome_quic().apply(&mut config);
    config
}

fn check_chrome_shape(wire: &[u8]) {
    let mut hello = HelloShape::parse(wire).unwrap();
    hello.extensions.sort_unstable();
    assert_eq!(
        hello.extensions,
        [0, 10, 13, 16, 27, 43, 45, 51, 57, 17613, 65037]
    );
    assert_eq!(hello.ciphers, [0x1301, 0x1302, 0x1303]);
    assert_eq!(hello.groups, [0x11ec, 0x1d, 0x17, 0x18]);
    assert_eq!(
        hello.signatures,
        [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
        ]
    );
    assert_eq!(hello.versions, [0x0304]);
    assert_eq!(hello.key_shares, [(0x11ec, 1216), (0x1d, 32)]);
    assert_eq!(hello.alpn, b"\x02h3\x05h3-29");
}

#[derive(Deserialize)]
struct Catalog {
    xray_version: String,
    xray_commit: String,
    utls_commit: String,
    empty_psk_on_cold_connect: Vec<String>,
    fingerprints: Vec<String>,
}

#[derive(Clone, Copy)]
enum Engine<'a> {
    Xray(&'a Path),
    BlazeCore,
}

struct PeerProcess {
    guard: ProcessGuard,
    _config: tempfile::NamedTempFile,
    log: tempfile::NamedTempFile,
}

impl PeerProcess {
    fn start(
        engine: Engine<'_>,
        config: &Value,
        reservation: std::net::TcpListener,
    ) -> io::Result<Self> {
        let mut file = tempfile::Builder::new().suffix(".json").tempfile()?;
        file.write_all(&serde_json::to_vec(config)?)?;
        file.flush()?;
        let log = tempfile::NamedTempFile::new()?;
        let output = log.reopen()?;
        let errors = output.try_clone()?;
        let mut command = engine.command();
        command
            .arg(file.path())
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(errors);
        drop(reservation);
        Ok(Self {
            guard: ProcessGuard::new(command.spawn()?, "TCP TLS fingerprint peer"),
            _config: file,
            log,
        })
    }

    fn diagnostic(&self, error: io::Error) -> io::Error {
        let log = std::fs::read_to_string(self.log.path()).unwrap_or_default();
        let diagnostic = log
            .lines()
            .rfind(|line| line.contains(EMPTY_PSK))
            .or_else(|| log.lines().last())
            .unwrap_or_default();
        io::Error::new(error.kind(), format!("{error}: {diagnostic}"))
    }

    async fn cold_psk_diagnostic(&self, error: io::Error) -> io::Error {
        let resolved = timeout(Duration::from_secs(2), async {
            loop {
                let diagnostic = self.diagnostic(io::Error::new(error.kind(), error.to_string()));
                if diagnostic.to_string().contains(EMPTY_PSK) {
                    return diagnostic;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        resolved.unwrap_or_else(|_| self.diagnostic(error))
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn implemented_profiles_exchange_vless_data_in_both_directions() {
    check_vless_profiles(|_| true).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn legacy_360_exchanges_vless_data_with_xray() {
    check_vless_profiles(|name| matches!(name, "360" | "hello360_auto" | "hello360_7_5")).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_draft_profiles_match_xray_and_exchange_vless_data() {
    const NAMES: [&str; 2] = ["hellochrome_115_pq", "hellochrome_120_pq"];
    let (_, binary) = reference();
    for name in NAMES {
        compare(name, &binary, false).await.unwrap_or_else(|error| {
            panic!("{name}: {error}");
        });
    }
    check_vless_profiles(|name| NAMES.contains(&name)).await;
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_draft_group_is_negotiated_by_blazecore_and_xray() {
    let (_, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let name = "hellochrome_120_pq";
    let tls = draft_only_server(&keys, name);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for engine in [Engine::Xray(&binary), Engine::BlazeCore] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks = reservation.local_addr().unwrap();
        let config =
            pinned_client_config(engine, socks, listener.local_addr().unwrap(), name, &keys);
        let mut peer = PeerProcess::start(engine, &config, reservation).unwrap();
        timeout(ECHO_TIMEOUT, check_draft(&tls, &listener, socks, &mut peer))
            .await
            .map_err(io::Error::from)
            .and_then(|result| result)
            .map_err(|error| peer.diagnostic(error))
            .unwrap();
    }
}

#[test]
fn chrome_psk_profiles_require_and_resume_a_tls_ticket() {
    let keys = CertificateFiles::new().unwrap();
    for name in serde_json::from_str::<Catalog>(FIXTURE)
        .unwrap()
        .empty_psk_on_cold_connect
    {
        exercise_ticket(&name, &keys);
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_psk_profiles_resume_vless_through_xray() {
    let (catalog, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = reservation.local_addr().unwrap();
    let engine = Engine::Xray(&binary);
    let mut config = engine.server_config(endpoint, &keys);
    config["inbounds"][0]["streamSettings"]["tlsSettings"]["enableSessionResumption"] = true.into();
    let mut peer = PeerProcess::start(engine, &config, reservation).unwrap();
    timeout(TIMEOUT, wait_for_listener(&mut peer.guard, endpoint))
        .await
        .unwrap()
        .unwrap();

    for name in catalog.empty_psk_on_cold_connect {
        resume_through_xray(&name, &keys, endpoint, echo.local_addr(), &peer).await;
    }
}

impl Catalog {
    fn supports_cold_exchange(&self, name: &str) -> bool {
        !self
            .empty_psk_on_cold_connect
            .iter()
            .any(|value| value == name)
    }
}

struct CertificateFiles {
    cert: tempfile::TempPath,
    key: tempfile::TempPath,
    sha256: String,
}

impl CertificateFiles {
    fn new() -> io::Result<Self> {
        let (cert, key) = generate_test_cert_files()?;
        let der = CertificateDer::from_pem_slice(&std::fs::read(&cert)?)
            .map_err(|error| invalid(&error.to_string()))?;
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
        Ok(Self {
            cert,
            key,
            sha256: digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }
}

#[tokio::test]
#[ignore = "Requires the Xray 26.11.9 release binary in BLAZECORE_TEST_XRAY_REFERENCE_BIN"]
async fn every_xray_fingerprint_has_a_cold_connect_outcome() {
    let (catalog, binary) = reference();
    let mut failures = Vec::new();
    for name in &catalog.fingerprints {
        let expects_empty_psk = catalog.empty_psk_on_cold_connect.contains(name);
        cold_reference(name, expects_empty_psk, &binary, &mut failures).await;
    }
    assert!(
        failures.is_empty(),
        "reference failures:\n{}",
        failures.join("\n")
    );
}

#[tokio::test]
#[ignore = "Strict parity check. Requires the pinned Xray reference binary and reports all current BlazeCore gaps"]
async fn all_tcp_tls_client_hellos_match_xray() {
    let (catalog, binary) = reference();
    let mut gaps = Vec::new();
    for name in &catalog.fingerprints {
        let expects_empty_psk = catalog.empty_psk_on_cold_connect.contains(name);
        if let Err(error) = compare(name, &binary, expects_empty_psk).await {
            gaps.push(format!("{name:?}: {error}"));
        }
    }
    assert!(
        gaps.is_empty(),
        "{}/{} TCP TLS fingerprint cases differ:\n{}",
        gaps.len(),
        catalog.fingerprints.len(),
        gaps.join("\n")
    );
}

fn reference() -> (Catalog, PathBuf) {
    let catalog: Catalog = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(catalog.fingerprints.len(), 65);
    assert!(catalog.fingerprints.iter().any(String::is_empty));
    assert!(!catalog.utls_commit.is_empty());
    let binary = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_XRAY_REFERENCE_BIN").expect("set Xray reference binary"),
    );
    let result = Command::new(&binary).arg("version").output().unwrap();
    let version = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && version.starts_with(&format!("Xray {} ", catalog.xray_version))
    );
    assert!(
        version
            .split_ascii_whitespace()
            .any(|part| part == catalog.xray_commit)
    );
    (catalog, binary)
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn chrome_psk_cold_connections_match_xray() {
    let (catalog, binary) = reference();
    for name in catalog.empty_psk_on_cold_connect {
        compare_cold_psk(&name, &binary)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

#[tokio::test]
#[ignore = "Requires the pinned Xray 26.11.9 release binary"]
async fn randomized_profiles_match_xray_generation_rules() {
    let (_, binary) = reference();
    for name in RANDOMIZED {
        compare_randomized(name, &binary)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

#[path = "xray_fingerprint_parity/engine.rs"]
mod engine;

// Xray picks one of ModernFingerprints independently in every process.
const MODERN: &[&str] = &[
    "hellofirefox_120",
    "hellofirefox_148",
    "hellochrome_120",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "helloios_13",
    "helloios_14",
    "helloedge_106",
    "hellosafari_26_3",
    "hello360_11_0",
    "helloqq_11_1",
];

#[path = "xray_fingerprint_parity/tickets.rs"]
mod tickets;
use tickets::*;

#[path = "xray_fingerprint_parity/comparisons.rs"]
mod comparisons;
use comparisons::*;

#[path = "xray_fingerprint_parity/exchange.rs"]
mod exchange;
use exchange::*;

#[path = "xray_fingerprint_parity/capture.rs"]
mod capture;
use capture::*;
