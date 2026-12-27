use std::{
    io,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use aws_lc_rs::{
    agreement,
    signature::{self, KeyPair},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use blazecore_test_support::{
    curl::{CurlOptions, run_curl},
    process::ProcessGuard,
    test_servers::start_local_http_server,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const USER: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";
const SHORT_ID: &str = "0123456789abcdef";

struct TaskGuard(JoinHandle<()>);
impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Peer {
    _guard: ProcessGuard,
    _config: tempfile::NamedTempFile,
    log: tempfile::NamedTempFile,
}

async fn start_peer(xray: bool, port: u16, config: Value) -> Peer {
    let file = peer_document(xray, config);
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut command = command(xray);
    let child = command
        .arg(file.path())
        .env("GOMAXPROCS", "1")
        .env("RUST_LOG", "blazecore=debug")
        .stdin(Stdio::null())
        .stdout(log.reopen().unwrap())
        .stderr(log.reopen().unwrap())
        .spawn()
        .unwrap();
    let peer = peer_guard(child, xray, file, log);
    wait_peer(port, &peer).await;
    peer
}

fn peer_guard(
    child: std::process::Child,
    xray: bool,
    file: tempfile::NamedTempFile,
    log: tempfile::NamedTempFile,
) -> Peer {
    Peer {
        _guard: ProcessGuard::new(
            child,
            if xray {
                "xray-reality"
            } else {
                "blazecore-reality"
            },
        ),
        _config: file,
        log,
    }
}

fn peer_document(xray: bool, config: serde_json::Value) -> tempfile::NamedTempFile {
    use std::io::Write;
    let mut file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    let document = if xray {
        serde_json::to_string_pretty(&config)
    } else {
        blazecore_test_support::config::to_string(&config)
    }
    .unwrap();
    file.write_all(document.as_bytes()).unwrap();
    file
}

fn command(xray: bool) -> Command {
    let binary = if xray {
        std::env::var_os("XRAY_BINARY")
            .expect("XRAY_BINARY must name the pinned Xray peer; this test never silently skips")
    } else {
        std::env::var_os("BLAZECORE_TEST_BLAZECORE_BIN")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_blazecore").into())
    };
    let mut command = Command::new(binary);
    if xray {
        command.args(["run", "-c"]);
    } else {
        command.args(["--no-reload", "--threads", "1"]);
    }
    command
}

async fn wait_peer(port: u16, peer: &Peer) {
    timeout(Duration::from_secs(10), async {
        loop {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "proxy listener did not become ready: {}",
            std::fs::read_to_string(peer.log.path()).unwrap_or_default()
        )
    });
}

async fn free_port() -> u16 {
    TcpListener::bind("0.0.0.0:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

type Exchange = (Vec<u8>, Vec<Vec<u8>>);
type Capture = Arc<Mutex<Vec<Exchange>>>;

struct Case {
    server_xray: bool,
    client_xray: bool,
    hybrid: bool,
    sign: bool,
    verify: bool,
    wrong_key: bool,
    padded: bool,
    vision: bool,
    fingerprint: &'static str,
    blaze_client_fingerprint: Option<&'static str>,
    expect_rejection: bool,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            server_xray: false,
            client_xray: false,
            hybrid: true,
            sign: false,
            verify: false,
            wrong_key: false,
            padded: true,
            vision: false,
            fingerprint: "chrome",
            blaze_client_fingerprint: None,
            expect_rejection: false,
        }
    }
}

async fn run_case(case: Case) {
    let keys = keys(&case);
    let (target_port, _target) = start_target(case.target_options()).await;
    let (target_port, target_captured, _target_tap) = start_tap(target_port).await;
    let app = start_local_http_server("0.0.0.0", 0).await.unwrap();
    let (server_port, _server) = start_server(&case, &keys, target_port).await;
    let (tap_port, captured, _tap) = start_tap(server_port).await;
    let client_port = free_port().await;
    let client_config = case.client_config(client_port, tap_port, &keys.public, &keys.verify_key);
    let _client = start_peer(case.client_xray, client_port, client_config).await;
    check_case(
        &case,
        client_port,
        app.local_addr().port(),
        &captured,
        &target_captured,
    )
    .await;
}

async fn assert_peer_transfers(case: &Case, client_port: u16, app_port: u16) -> bool {
    let output = run_curl(
        &format!("http://127.0.0.1:{app_port}/bytes/204800"),
        CurlOptions::new()
            .proxy(format!("http://127.0.0.1:{client_port}"))
            .timeout(10)
            .fail_on_http_error(true),
    )
    .await
    .unwrap();
    let expected_success = assert_status(case, &output);
    if expected_success {
        assert_eq!(output.stdout, vec![b'X'; 204800]);
        verify_echo(client_port, app_port).await;
    }
    expected_success
}

#[tokio::test]
async fn reality_xray_hybrid_default_and_classical_fallback() {
    for (server_xray, client_xray) in [(true, false), (false, true), (true, true), (false, false)] {
        for hybrid in [true, false] {
            run_case(Case {
                server_xray,
                client_xray,
                hybrid,
                ..Case::default()
            })
            .await;
        }
    }
    run_case(Case {
        client_xray: true,
        fingerprint: "firefox",
        ..Case::default()
    })
    .await;
}

#[tokio::test]
async fn versioned_reality_fingerprints_exchange_data_with_xray() {
    fingerprint_matrix().await;
    // Xray 26.11.9 requires an ML-KEM share even if the target negotiates X25519.
    run_case(Case {
        client_xray: true,
        server_xray: true,
        hybrid: false,
        fingerprint: "hellofirefox_120",
        expect_rejection: true,
        ..Case::default()
    })
    .await;
}

async fn fingerprint_matrix() {
    for (fingerprint, hybrid) in [
        ("hellochrome_155", true),
        ("hellofirefox_120", false),
        ("hellosafari_26_3", true),
    ] {
        for client_xray in [false, true] {
            run_case(Case {
                client_xray,
                server_xray: !client_xray,
                hybrid,
                fingerprint,
                blaze_client_fingerprint: Some(fingerprint),
                expect_rejection: !client_xray && !hybrid,
                ..Case::default()
            })
            .await;
        }
    }
}

#[tokio::test]
async fn reality_xray_mldsa_required_and_optional() {
    for (server_xray, client_xray) in [(true, false), (false, true), (false, false)] {
        verify_signatures((server_xray, client_xray)).await;
        run_case(Case {
            server_xray,
            client_xray,
            sign: true,
            verify: true,
            wrong_key: true,
            ..Case::default()
        })
        .await;
        run_case(Case {
            server_xray,
            client_xray,
            verify: true,
            ..Case::default()
        })
        .await;
    }
    reject_unpadded().await;
}

async fn reject_unpadded() {
    run_case(Case {
        sign: true,
        verify: true,
        padded: false,
        ..Case::default()
    })
    .await;
}

#[tokio::test]
async fn reality_xray_vision_hybrid() {
    for (server_xray, client_xray) in [(true, false), (false, true)] {
        run_case(Case {
            server_xray,
            client_xray,
            sign: true,
            verify: true,
            vision: true,
            ..Case::default()
        })
        .await;
    }
}

#[derive(Clone, Copy)]
struct TargetOptions {
    hybrid: bool,
    padded: bool,
}

#[derive(Clone, Copy)]
struct ExpectedTls {
    classical_profile: bool,
    hybrid: bool,
}

#[path = "reality_xray/tls.rs"]
mod tls;
use tls::*;

#[path = "reality_xray/config.rs"]
mod config;

struct Keys {
    private: String,
    public: String,
    seed: [u8; 32],
    verify_key: String,
}
fn keys(case: &Case) -> Keys {
    let private = [42; 32];
    let public = agreement::PrivateKey::from_private_key(&agreement::X25519, &private)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let private = URL_SAFE_NO_PAD.encode(private);
    let public = URL_SAFE_NO_PAD.encode(public.as_ref());
    let seed = [7; 32];
    let signing = signature::PqdsaKeyPair::from_seed(
        &signature::ML_DSA_65_SIGNING,
        &if case.wrong_key { [8; 32] } else { seed },
    )
    .unwrap();
    let verify_key = URL_SAFE_NO_PAD.encode(signing.public_key().as_ref());
    Keys {
        private,
        public,
        seed,
        verify_key,
    }
}
async fn start_server(case: &Case, keys: &Keys, target_port: u16) -> (u16, Peer) {
    let server_port = free_port().await;
    let server_config = case.server_config(
        server_port,
        target_port,
        &keys.private,
        &URL_SAFE_NO_PAD.encode(keys.seed),
    );
    let server = start_peer(case.server_xray, server_port, server_config).await;
    (server_port, server)
}
async fn check_case(
    case: &Case,
    client_port: u16,
    app_port: u16,
    captured: &Capture,
    target_captured: &Capture,
) {
    let start = std::time::Instant::now();
    let classical_profile = classical_profile(case);
    if assert_peer_transfers(case, client_port, app_port).await {
        assert_captured_tls_shape(
            captured,
            target_captured,
            ExpectedTls {
                classical_profile,
                hybrid: case.hybrid,
            },
        );
    }
    eprintln!(
        "REALITY peer case: hybrid={} mldsa={} elapsed={:?}",
        case.hybrid,
        case.verify,
        start.elapsed()
    );
}

fn classical_profile(case: &Case) -> bool {
    if case.client_xray {
        case.fingerprint == "hellofirefox_120"
    } else {
        case.blaze_client_fingerprint == Some("hellofirefox_120")
    }
}

async fn verify_signatures((server_xray, client_xray): (bool, bool)) {
    for verify in [true, false] {
        run_case(Case {
            server_xray,
            client_xray,
            sign: true,
            verify,
            ..Case::default()
        })
        .await;
    }
}

impl Case {
    fn target_options(&self) -> TargetOptions {
        TargetOptions {
            hybrid: self.hybrid,
            padded: self.padded,
        }
    }
}

async fn verify_echo(client_port: u16, app_port: u16) {
    let payload: Vec<_> = (0..204800).map(|i| (i % 251) as u8).collect();
    let echoed = run_curl(
        &format!("http://127.0.0.1:{app_port}/echo"),
        CurlOptions::new()
            .proxy(format!("http://127.0.0.1:{client_port}"))
            .post_data(payload.clone())
            .timeout(10)
            .fail_on_http_error(true),
    )
    .await
    .unwrap();
    assert!(
        echoed.status.success(),
        "{}",
        String::from_utf8_lossy(&echoed.stderr)
    );
    assert_eq!(echoed.stdout, payload);
}

fn assert_status(case: &Case, output: &std::process::Output) -> bool {
    let Case {
        server_xray,
        client_xray,
        hybrid,
        sign,
        verify,
        wrong_key,
        padded,
        expect_rejection,
        ..
    } = *case;
    let expected_success =
        !expect_rejection && (!verify || (sign && !wrong_key)) && (!sign || padded);
    assert_eq!(
        output.status.success(),
        expected_success,
        "server_xray={server_xray} client_xray={client_xray} hybrid={hybrid} sign={sign} verify={verify} wrong_key={wrong_key} padded={padded}; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    expected_success
}
