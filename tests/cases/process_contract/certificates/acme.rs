use super::*;
use std::os::unix::fs::PermissionsExt;

pub(super) async fn retry() {
    timeout(Duration::from_secs(10), check_retry())
        .await
        .unwrap();
}

pub(super) async fn failures() {
    timeout(Duration::from_secs(12), report_failures())
        .await
        .unwrap();
}

pub(super) fn managed_check() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let state = directory.path().join("state");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    occupied.set_nonblocking(true).unwrap();
    let challenge = occupied.local_addr().unwrap();
    let config = check_config(&state, challenge);
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    for mode in ["check", "--dry-run"] {
        check_mode(&path, &state, &occupied, mode);
    }
}

async fn check_retry() {
    let directory = tempfile::tempdir().unwrap();
    let state = private_state(&directory);
    let ca = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/directory", ca.local_addr().unwrap());
    let retry_at = chrono::Utc::now().timestamp() + 3600;
    write_retry(&state, &url, retry_at);
    let mut child = start_retry(&directory, &state, &url);
    let marker = "ACME retry deferred until Unix time";
    wait_for_retry(&mut child, marker, &state, retry_at).await;
    assert!(
        timeout(Duration::from_millis(200), ca.accept())
            .await
            .is_err()
    );
    stop_retry(&mut child, marker).await;
}

fn private_state(directory: &tempfile::TempDir) -> std::path::PathBuf {
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    state
}

fn write_retry(state: &std::path::Path, url: &str, retry_at: i64) {
    let state_file = state.join("state.json");
    std::fs::write(&state_file, serde_json::to_vec(&json!({
            "directory_url": url, "domains": ["proxy.test"], "account_key": "not used until retry",
            "credentials": null, "certificate": null, "private_key": null, "order_url": null, "order_key": null, "retry_at": retry_at
        })).unwrap()).unwrap();
    std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn start_retry(directory: &tempfile::TempDir, state: &std::path::Path, url: &str) -> Process {
    let path = directory.path().join("config.json");
    let (challenge_listener, challenge) = reserve_address();
    let (proxy_listener, proxy) = reserve_address();
    std::fs::write(&path, blazecore_test_support::config::to_string(&json!([
            {"certificate_source": "managed", "type": "acme", "domains": ["proxy.test"], "directory_url": url,
             "state_dir": state, "challenge": {"type": "http01", "listen": [challenge.to_string()]}},
            {"address": proxy.to_string(), "protocol": {"type": "socks"}}
        ])).unwrap()).unwrap();
    drop(challenge_listener);
    drop(proxy_listener);
    with_default_logging(&path)
}

async fn wait_for_retry(child: &mut Process, marker: &str, state: &std::path::Path, retry_at: i64) {
    loop {
        let line = child.lines.recv().await.unwrap();
        if line.contains(marker) {
            assert!(
                line.contains("managed")
                    && line.contains(state.to_str().unwrap())
                    && line.contains(&retry_at.to_string()),
                "{line}"
            );
            break;
        }
    }
}

async fn report_failures() {
    let directory = tempfile::tempdir().unwrap();
    let (cert, key) = pem_files(&directory);
    let ca = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/directory", ca.local_addr().unwrap());
    let mut fixture = tokio::task::JoinSet::new();
    fixture.spawn(unavailable(ca));
    let mut child = start_failure(&directory, &cert, &key, &url);
    child.wait_for("ACME directory returned HTTP 503").await;
    std::fs::write(&key, "invalid replacement").unwrap();
    child
        .wait_for("Certificate source files update failed")
        .await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    fixture.join_next().await.unwrap().unwrap();
}

fn pem_files(directory: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let pair = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let cert = directory.path().join("cert.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    (cert, key)
}

fn start_failure(
    directory: &tempfile::TempDir,
    cert: &std::path::Path,
    key: &std::path::Path,
    url: &str,
) -> Process {
    let path = directory.path().join("config.json");
    let (challenge_listener, challenge) = reserve_address();
    let (proxy_listener, proxy) = reserve_address();
    std::fs::write(&path, blazecore_test_support::config::to_string(&json!([
            {"certificate_source": "files", "type": "files", "cert": cert, "key": key},
            {"certificate_source": "managed", "type": "acme", "domains": ["proxy.test"], "directory_url": url,
                "state_dir": directory.path().join("state"), "challenge": {"type": "http01", "listen": [challenge.to_string()]}},
            {"address": proxy.to_string(), "protocol": {"type": "tls", "default_tls_target": {
                "certificate_source": "files", "protocol": {"type": "socks"}}}}
        ])).unwrap()).unwrap();
    drop(challenge_listener);
    drop(proxy_listener);
    with_default_logging(&path)
}

async fn unavailable(ca: tokio::net::TcpListener) {
    let (mut stream, _) = ca.accept().await.unwrap();
    read_headers(&mut stream).await;
    stream
        .write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await
        .unwrap();
}

async fn read_headers(stream: &mut tokio::net::TcpStream) {
    let mut request = [0; 4096];
    let mut received = 0;
    while !request[..received]
        .windows(4)
        .any(|bytes| bytes == b"\r\n\r\n")
    {
        assert!(
            received < request.len(),
            "request headers exceed fixture limit"
        );
        let count = stream.read(&mut request[received..]).await.unwrap();
        assert_ne!(count, 0, "request ended before headers");
        received += count;
    }
}

fn check_config(state: &std::path::Path, challenge: std::net::SocketAddr) -> Value {
    json!([
        {"certificate_source":"managed", "type":"acme", "domains":["proxy.test"], "state_dir":state,
            "directory_url":format!("http://{challenge}/directory"),
            "challenge":{"type":"http01", "listen":[challenge.to_string()]}},
        {"address":available_address().to_string(), "protocol":{"type":"tls", "tls_targets":{"proxy.test":{
            "certificate_source":"managed", "protocol":{"type":"socks"}
        }}}}
    ])
}

fn check_mode(
    path: &std::path::Path,
    state: &std::path::Path,
    occupied: &std::net::TcpListener,
    mode: &str,
) {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!state.exists());
    assert_eq!(
        occupied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

async fn stop_retry(child: &mut Process, marker: &str) {
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    while let Some(line) = child.lines.recv().await {
        assert!(!line.contains(marker), "duplicate retry message: {line}");
    }
}
