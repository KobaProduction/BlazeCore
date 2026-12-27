use super::*;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;

pub(super) async fn retained() {
    for flags in [vec![], vec!["--no-reload"]] {
        retain_flows(&flags).await;
    }
}

pub(super) async fn edits() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let address = available_address();
    let value = write_config(
        &path,
        address,
        echo.local_addr(),
        "http://127.0.0.1:1/rules.json",
        "7d",
    );
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    change_cached_file(&cache, &mut child, address).await;
    change_yaml(value, &path, &mut child, address).await;
}

async fn change_cached_file(
    cache: &std::path::Path,
    child: &mut Process,
    address: std::net::SocketAddr,
) {
    cached(cache, BLOCK);
    quiet(child).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
}

async fn change_yaml(
    mut value: serde_json::Value,
    path: &std::path::Path,
    child: &mut Process,
    address: std::net::SocketAddr,
) {
    value[1]["rules"].as_array_mut().unwrap().remove(0);
    save(path, &value);
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

pub(super) async fn cancel() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = configure(&path, address, address, &listener, "1s");
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    let mut pending = request(&listener).await;
    value[1]["rules"] =
        serde_json::json!([{"masks": {"any_destination": true}, "action": "block"}]);
    save(&path, &value);
    child.wait_for("Servers ready").await;
    assert_cancelled(&mut pending, &cache, &dir).await;
    blocked(address).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn assert_cancelled(
    pending: &mut tokio::net::TcpStream,
    cache: &std::path::Path,
    dir: &tempfile::TempDir,
) {
    assert!(
        timeout(Duration::from_secs(2), pending.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(std::fs::read(cache).unwrap(), MISS);
    assert!(
        !dir.path()
            .join("cache/rules.json.blazecore-update.tmp")
            .exists()
    );
}

async fn retain_flows(flags: &[&str]) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let address = available_address();
    write_secret(&path, address, echo.local_addr(), &listener);
    let (mut child, _retained) = assert_retained(&path, flags, address, &listener).await;
    invalid_update(&cache, &listener, &mut child).await;
    assert_restart(&dir, &path, address).await;
}

fn write_secret(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
) {
    write_config(
        path,
        address,
        target,
        &format!(
            "http://{}/rules.json?SECRET",
            listener.local_addr().unwrap()
        ),
        "1s",
    );
}

async fn assert_retained(
    path: &std::path::Path,
    flags: &[&str],
    address: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
) -> (Process, TcpStream) {
    let mut child = Process::start(path, flags);
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    respond(request(listener).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut retained).await;
    (child, retained)
}

async fn invalid_update(
    cache: &std::path::Path,
    listener: &tokio::net::TcpListener,
    child: &mut Process,
) {
    let original = std::fs::metadata(cache).unwrap();
    respond(request(listener).await, BLOCK).await;
    respond(request(listener).await, b"SECRET invalid data").await;
    let pending = request(listener).await;
    quiet(child).await;
    assert_eq!(std::fs::read(cache).unwrap(), BLOCK);
    let current = std::fs::metadata(cache).unwrap();
    assert_eq!(current.ino(), original.ino());
    assert_eq!(current.modified().unwrap(), original.modified().unwrap());
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(pending);
}

async fn assert_restart(
    dir: &tempfile::TempDir,
    path: &std::path::Path,
    address: std::net::SocketAddr,
) {
    assert!(
        !dir.path()
            .join("cache/rules.json.blazecore-update.tmp")
            .exists()
    );
    let mut restarted = Process::start(path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}
