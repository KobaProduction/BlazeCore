use super::*;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;

pub(super) async fn staging() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        check_staging(signal).await;
    }
}

pub(super) async fn bind() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = occupied.local_addr().unwrap();
    configure(&path, address, address, &origin, "7d");
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, BLOCK).await;
    assert!(!child.exit().await.success());
    assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
    let installed = std::fs::metadata(&cache).unwrap();
    assert!(command(&path, &["--dry-run"]).await.status.success());

    drop(origin);
    drop(occupied);
    restart_installed(&path, address, &cache, installed).await;
}

async fn restart_installed(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    cache: &std::path::Path,
    installed: std::fs::Metadata,
) {
    let mut restarted = Process::start(path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::metadata(cache).unwrap().ino(), installed.ino());
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}

pub(super) async fn activation() {
    for refresh in [false, true] {
        check_activation(refresh).await;
    }
}

async fn check_activation(refresh: bool) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let (reservation, address) = crate::reserve_address();
    let mut value = configure_grace(&path, address, echo.local_addr(), &origin);
    prepare_cache(&cache, refresh);
    drop(reservation);
    let (mut child, mut retained) = start_with_connection(&path, address).await;
    let cache = add_broken_listener(&dir, &path, &mut value, &mut child, refresh);
    rejected_refresh(&origin, &mut retained, address, &mut child).await;
    let installed = assert_restored(&cache, &dir, &mut retained, address).await;

    drop(origin);
    repair_listener(&dir, &mut child, &mut retained, address).await;
    check_metadata(&cache, installed, &mut child).await;
    restart_blocked(&path, address, &cache).await;
}

fn configure_grace(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
) -> serde_json::Value {
    let mut value = configure(path, address, target, origin, "7d");
    value[0]["global_settings"]["reload_grace_secs"] = serde_json::json!(60);
    save(path, &value);
    value
}

fn prepare_cache(cache: &std::path::Path, refresh: bool) {
    cached(cache, MISS);
    if refresh {
        std::fs::File::open(cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 86400))
            .unwrap();
    }
}

async fn start_with_connection(
    path: &std::path::Path,
    address: std::net::SocketAddr,
) -> (Process, TcpStream) {
    let mut child = Process::start(path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    (child, retained)
}

fn add_broken_listener(
    dir: &tempfile::TempDir,
    path: &std::path::Path,
    value: &mut serde_json::Value,
    child: &mut Process,
    refresh: bool,
) -> std::path::PathBuf {
    let mut cache = dir.path().join("cache/rules.json");
    let missing = dir.path().join("missing");
    value.as_array_mut().unwrap().push(serde_json::json!({
        "path": missing.join("listener.sock"), "protocol": {"type": "socks"}
    }));
    save(path, value);
    if !refresh {
        cache = dir.path().join("cache/changed.json");
        value[1]["rules"][0]["path"] = serde_json::json!("cache/changed.json");
        save(path, value);
        child.signal(libc::SIGHUP);
    }
    cache
}

async fn rejected_refresh(
    origin: &tokio::net::TcpListener,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
    child: &mut Process,
) {
    let pending = request(origin).await;
    roundtrip(retained).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    respond(pending, BLOCK).await;
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
}

async fn assert_restored(
    cache: &std::path::Path,
    dir: &tempfile::TempDir,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) -> std::fs::Metadata {
    assert_eq!(std::fs::read(cache).unwrap(), BLOCK);
    assert!(
        !dir.path()
            .join("cache/rules.json.blazecore-update.tmp")
            .exists()
    );
    let installed = std::fs::metadata(cache).unwrap();
    roundtrip(retained).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    installed
}

async fn repair_listener(
    dir: &tempfile::TempDir,
    child: &mut Process,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) {
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(retained).await;
}

async fn check_metadata(
    cache: &std::path::Path,
    installed: std::fs::Metadata,
    child: &mut Process,
) {
    let current = std::fs::metadata(cache).unwrap();
    assert_eq!(current.ino(), installed.ino());
    assert_eq!(current.modified().unwrap(), installed.modified().unwrap());
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn restart_blocked(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    cache: &std::path::Path,
) {
    let mut restarted = Process::start(path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::read(cache).unwrap(), BLOCK);
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}

async fn check_staging(signal: i32) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure(&path, address, address, &listener, "7d");
    let mut first = Process::start(&path, &["--no-reload"]);
    let pending = request(&listener).await;
    first.signal(signal);
    let _ = first.exit().await;
    drop(pending);
    assert!(!dir.path().join("cache/rules.json").exists());
    recover_staging(&dir, &path, &listener).await;
}

async fn recover_staging(
    dir: &tempfile::TempDir,
    path: &std::path::Path,
    listener: &tokio::net::TcpListener,
) {
    let stage = dir.path().join("cache/rules.json.blazecore-update.tmp");
    cached(&stage, b"abandoned stage");
    assert!(stage.exists());
    let mut recovered = Process::start(path, &["--no-reload"]);
    respond(request(listener).await, BLOCK).await;
    recovered.wait_for("Servers ready").await;
    recovered.signal(libc::SIGTERM);
    assert!(recovered.exit().await.success());
    assert!(!stage.exists());
    assert_eq!(
        std::fs::read(dir.path().join("cache/rules.json")).unwrap(),
        BLOCK
    );
}
