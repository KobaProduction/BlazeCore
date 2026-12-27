use std::io::BufRead;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use blazecore_test_support::process::ProcessGuard;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio_util::task::AbortOnDropHandle;

const SECRET: &str = "controller-differential-test";

fn address() -> SocketAddr {
    std::net::TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .map(|address| SocketAddr::from(([127, 0, 0, 1], address.port())))
        .unwrap()
}

async fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Value,
    authenticated: bool,
) -> (u16, Value) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let request = make_request(method, path, body, authenticated);
        let response = sender.send_request(request).await.unwrap();
        response_body(response).await
    })
    .await
    .unwrap()
}

async fn ready(address: SocketAddr, process: &mut ProcessGuard) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                process.try_wait().unwrap().is_none(),
                "backend exited during startup"
            );
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn start_blazecore(path: &Path) -> ProcessGuard {
    let mut child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1", "--no-reload"])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let process = ProcessGuard::new(child, "Clash API BlazeCore");
    let (ready, started) = tokio::sync::oneshot::channel();
    watch_startup(stdout, ready);
    tokio::time::timeout(Duration::from_secs(10), started)
        .await
        .expect("BlazeCore forwarding activation timed out")
        .expect("BlazeCore exited before forwarding activation");
    process
}

fn watch_startup(stdout: std::process::ChildStdout, ready: tokio::sync::oneshot::Sender<()>) {
    std::thread::spawn(move || {
        let mut ready = Some(ready);
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            if line.contains("Servers ready")
                && let Some(ready) = ready.take()
            {
                let _ = ready.send(());
            }
        }
    });
}

async fn proxy_ready(address: SocketAddr, name: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while request(
            address,
            "GET",
            &format!("/proxies/{name}"),
            Value::Null,
            true,
        )
        .await
        .0 != 200
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn forwarding_ready(socks: SocketAddr, target: SocketAddr, process: &mut ProcessGuard) {
    // Mihomo publishes its catalog/listeners before the tunnel leaves its loading state.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                process.try_wait().unwrap().is_none(),
                "Mihomo exited during activation"
            );
            let attempt = tokio::time::timeout(Duration::from_secs(1), probe(socks, target)).await;
            if matches!(attempt, Ok(Ok(true))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Mihomo forwarding activation timed out");
}

#[tokio::test]
async fn clash_api_pinned_mihomo_contract() {
    let binary = std::env::var_os("BLAZECORE_TEST_MIHOMO_BIN").expect(
        "set BLAZECORE_TEST_MIHOMO_BIN to Mihomo built at 94b13aed49b8dc41973e4bb3f721c5fa2c5c5c1f",
    );
    let directory = tempfile::tempdir().unwrap();
    let blazecore = address();
    let mihomo = address();
    let blazecore_config = directory.path().join("blazecore.json");
    let mihomo_config = directory.path().join("mihomo.yaml");
    write_core(&blazecore_config, blazecore);
    write_mihomo(&mihomo_config, mihomo);
    let mut blazecore_process = start_blazecore(&blazecore_config).await;
    let mut mihomo_process = start_mihomo(binary, &directory, &mihomo_config);
    ready(blazecore, &mut blazecore_process).await;
    ready(mihomo, &mut mihomo_process).await;
    proxy_ready(mihomo, "outbound").await;
    check_responses(blazecore, mihomo).await;
    check_backends(blazecore, mihomo).await;
}

#[tokio::test]
async fn clash_api_quic_tcp_udp_accounting_and_stream_cancellation() {
    quic::run().await
}

fn make_request(
    method: &str,
    path: &str,
    body: Value,
    authenticated: bool,
) -> hyper::Request<Full<Bytes>> {
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost");
    if authenticated {
        builder = builder.header("Authorization", format!("Bearer {SECRET}"));
    }
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&body).unwrap()
    };
    builder.body(Full::new(Bytes::from(bytes))).unwrap()
}
async fn response_body(response: hyper::Response<hyper::body::Incoming>) -> (u16, Value) {
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)))
        },
    )
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn probe(socks: std::net::SocketAddr, target: std::net::SocketAddr) -> std::io::Result<bool> {
    let mut stream = blazecore_test_support::wireguard::connect(socks.port(), target).await?;
    stream.write_all(b"ready").await?;
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await?;
    Ok::<_, std::io::Error>(reply == *b"ready")
}

async fn providers(backend: std::net::SocketAddr, blazecore: std::net::SocketAddr) {
    for path in ["/providers/proxies", "/providers/rules"] {
        let (status, providers) = request(backend, "GET", path, Value::Null, true).await;
        assert_eq!(status, 200);
        assert!(providers["providers"].is_object());
        // Mihomo synthesizes Compatible providers; BlazeCore has no managed providers.
        if backend == blazecore || path == "/providers/rules" {
            assert_eq!(providers, json!({"providers":{}}));
        }
    }
}

type RequestCase = (&'static str, &'static str, Value, bool, u16);
fn cases() -> [RequestCase; 7] {
    [
        ("GET", "/proxies", Value::Null, false, 401),
        ("GET", "/proxies/missing", Value::Null, true, 404),
        select("/proxies/DIRECT", "DIRECT", 400),
        select("/proxies/outbound", "missing", 400),
        select("/proxies/outbound", "DIRECT", 204),
        ("DELETE", "/connections/missing", Value::Null, true, 204),
        ("DELETE", "/connections", Value::Null, true, 204),
    ]
}
fn select(path: &'static str, name: &str, status: u16) -> RequestCase {
    ("PUT", path, json!({"name":name}), true, status)
}

fn write_core(blazecore_config: &std::path::Path, blazecore: std::net::SocketAddr) {
    std::fs::write(
        blazecore_config,
        blazecore_test_support::config::to_string(&json!([
            {"clash_api_address":format!("0.0.0.0:{}", blazecore.port()), "secret":SECRET},
            {"client_group":"outbound", "type":"selector", "client_chains":["direct"]}
        ]))
        .unwrap(),
    )
    .unwrap();
}

fn write_mihomo(mihomo_config: &std::path::Path, mihomo: std::net::SocketAddr) {
    std::fs::write(
        mihomo_config,
        serde_yaml::to_string(&json!({
            "external-controller":format!("0.0.0.0:{}", mihomo.port()), "secret":SECRET,
            "mode":"rule", "log-level":"silent", "ipv6":true,
            "proxy-groups":[{"name":"outbound", "type":"select", "proxies":["DIRECT"]}],
            "rules":["MATCH,outbound"], "profile":{"store-selected":false}
        }))
        .unwrap(),
    )
    .unwrap();
}

fn start_mihomo(
    binary: std::ffi::OsString,
    directory: &tempfile::TempDir,
    mihomo_config: &std::path::Path,
) -> ProcessGuard {
    ProcessGuard::new(
        Command::new(binary)
            .arg("-d")
            .arg(directory.path())
            .arg("-f")
            .arg(mihomo_config)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
        "pinned Mihomo",
    )
}

async fn check_responses(blazecore: std::net::SocketAddr, mihomo: std::net::SocketAddr) {
    for (method, path, body, auth, status) in cases() {
        let ours = request(blazecore, method, path, body.clone(), auth).await;
        let reference = request(mihomo, method, path, body, auth).await;
        assert_eq!(ours.0, status, "BlazeCore {path}: {ours:?}");
        assert_eq!(reference.0, status, "Mihomo {path}: {reference:?}");
        if status >= 400 {
            assert!(ours.1["message"].is_string(), "{ours:?}");
            assert!(reference.1["message"].is_string(), "{reference:?}");
        } else {
            assert_eq!(ours.1, reference.1);
        }
    }
}

async fn check_backends(blazecore: std::net::SocketAddr, mihomo: std::net::SocketAddr) {
    for backend in [blazecore, mihomo] {
        let (status, proxies) = request(backend, "GET", "/proxies", Value::Null, true).await;
        assert_eq!(status, 200);
        assert!(proxies["proxies"].is_object());
        assert_eq!(proxies["proxies"]["outbound"]["now"], "DIRECT");
        let (_, groups) = request(backend, "GET", "/group", Value::Null, true).await;
        assert!(groups["proxies"].is_array());
        providers(backend, blazecore).await;
        let (_, connections) = request(backend, "GET", "/connections", Value::Null, true).await;
        // The pinned Go backend encodes an empty slice as null; BlazeCore always emits an array.
        assert!(
            connections["connections"].is_array()
                || (backend == mihomo && connections["connections"].is_null())
        );
        assert_eq!(connections["uploadTotal"], 0);
        assert_eq!(connections["downloadTotal"], 0);
    }
}

#[path = "clash_api/quic.rs"]
mod quic;
