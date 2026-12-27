use super::*;

pub(super) async fn generated() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure_cache(&path, address, &origin);
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    check_generated(&dir);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(origin);
    assert!(command(&path, &["--dry-run"]).await.status.success());
    restart_blocked(&path, address).await;
}

fn configure_cache(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
) {
    let mut value = write_memory_config(
        path,
        address,
        address,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "7d",
    );
    value.as_array_mut().unwrap().insert(
        0,
        serde_json::json!({"global_settings": {"rule_cache_dir": "./cache"}}),
    );
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&value).unwrap(),
    )
    .unwrap();
}

fn check_generated(dir: &tempfile::TempDir) {
    let files: Vec<_> = std::fs::read_dir(dir.path().join("cache"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rules"))
        .collect();
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), BLOCK);
    assert_eq!(std::fs::metadata(&files[0]).unwrap().mode() & 0o777, 0o600);
}

async fn restart_blocked(path: &std::path::Path, address: std::net::SocketAddr) {
    let mut restarted = Process::start(path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}

pub(super) async fn save_failure() {
    for cold_start in [false, true] {
        check_save_failure(cold_start).await;
    }
}

pub(super) async fn lost_lease() {
    for replace_root in [false, true] {
        replace_lease(replace_root).await;
    }
}

pub(super) async fn offline() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let root = dir.path().join("cache");
    let cache = root.join("rules.json");
    std::fs::remove_dir(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure_offline(&path, address, &listener);
    reject_missing_cache(&path, &root).await;
    reject_invalid_cache(&path, &root, &cache).await;
    refresh_invalid_cache(&path, &listener, address, &cache).await;
    reject_unsafe_cache(&path, &dir, &cache).await;
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    assert!(TcpStream::connect(address).await.is_err());
}

fn configure_offline(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
) {
    write_config(
        path,
        address,
        address,
        &format!(
            "http://{}/rules.json?SECRET",
            listener.local_addr().unwrap()
        ),
        "7d",
    );
}

async fn reject_missing_cache(path: &std::path::Path, root: &std::path::Path) {
    let output = command(path, &["--dry-run"]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("offline checks never download"));
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["check", "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("offline checks never download"));
    assert!(!root.exists());
}

async fn reject_invalid_cache(
    path: &std::path::Path,
    root: &std::path::Path,
    cache: &std::path::Path,
) {
    std::fs::create_dir(root).unwrap();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    cached(cache, br#"{"version":1,"SECRET":[]}"#);
    let output = command(path, &["--dry-run"]).await;
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("offline checks never download"), "{error}");
    assert!(!error.contains("SECRET"), "{error}");
    assert_eq!(
        std::fs::read(cache).unwrap(),
        br#"{"version":1,"SECRET":[]}"#
    );
}

async fn refresh_invalid_cache(
    path: &std::path::Path,
    listener: &tokio::net::TcpListener,
    address: std::net::SocketAddr,
    cache: &std::path::Path,
) {
    let mut child = Process::start(path, &[]);
    respond(request(listener).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::read(cache).unwrap(), BLOCK);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn reject_unsafe_cache(
    path: &std::path::Path,
    dir: &tempfile::TempDir,
    cache: &std::path::Path,
) {
    std::fs::remove_file(cache).unwrap();
    let external = dir.path().join("external.json");
    cached(&external, MISS);
    std::os::unix::fs::symlink(&external, cache).unwrap();
    assert!(!command(path, &["--dry-run"]).await.status.success());
    assert_eq!(std::fs::read(&external).unwrap(), MISS);
    std::fs::remove_file(cache).unwrap();
    cached(cache, MISS);
    std::fs::set_permissions(cache, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!command(path, &["--dry-run"]).await.status.success());
    assert_eq!(std::fs::read(cache).unwrap(), MISS);
}

async fn check_save_failure(cold_start: bool) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    let stage = dir.path().join("cache/rules.json.blazecore-update.tmp");
    let trap = dir.path().join("untouched");
    trap_stage(&trap, &stage, &cache, cold_start);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    configure_refresh(&path, address, echo.local_addr(), &origin);
    let mut child = start_blocked(&path, &origin, address, cold_start).await;
    check_trap(&trap, &cache, cold_start);
    cancel_refresh(&origin, &mut child, address).await;
    repair_cache(&stage, origin, &cache, &mut child).await;
    restart_blocked(&path, address).await;
}

fn trap_stage(
    trap: &std::path::Path,
    stage: &std::path::Path,
    cache: &std::path::Path,
    cold_start: bool,
) {
    std::fs::write(trap, b"untouched").unwrap();
    std::os::unix::fs::symlink(trap, stage).unwrap();
    if !cold_start {
        cached(cache, MISS);
    }
}

fn configure_refresh(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
) {
    write_config(
        path,
        address,
        target,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "1s",
    );
}

async fn start_blocked(
    path: &std::path::Path,
    origin: &tokio::net::TcpListener,
    address: std::net::SocketAddr,
    cold_start: bool,
) -> Process {
    let mut child = Process::start(path, &["--no-reload"]);
    if !cold_start {
        child.wait_for("Servers ready").await;
        roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    }
    respond(request(origin).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    child
}

fn check_trap(trap: &std::path::Path, cache: &std::path::Path, cold_start: bool) {
    assert_eq!(std::fs::read(trap).unwrap(), b"untouched");
    if cold_start {
        assert!(!cache.exists());
    } else {
        assert_eq!(std::fs::read(cache).unwrap(), MISS);
    }
}

async fn cancel_refresh(
    origin: &tokio::net::TcpListener,
    child: &mut Process,
    address: std::net::SocketAddr,
) {
    let mut cancelled = request(origin).await;
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    assert!(
        timeout(Duration::from_secs(2), cancelled.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    drop(cancelled);
    blocked(address).await;
}

async fn repair_cache(
    stage: &std::path::Path,
    origin: tokio::net::TcpListener,
    cache: &std::path::Path,
    child: &mut Process,
) {
    std::fs::remove_file(stage).unwrap();
    respond(request(&origin).await, BLOCK).await;
    let pending = request(&origin).await;
    assert_eq!(std::fs::read(cache).unwrap(), BLOCK);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(pending);
    drop(origin);
}

async fn replace_lease(replace_root: bool) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let root = dir.path().join("cache");
    let cache = root.join("rules.json");
    cached(&cache, MISS);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    configure_refresh(&path, address, echo.local_addr(), &origin);
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let pending = request(&origin).await;
    replace_files(&root, &cache, &dir, replace_root);
    check_replacement(pending, &mut child, address, &cache, &root).await;
}

fn replace_files(
    root: &std::path::Path,
    cache: &std::path::Path,
    dir: &tempfile::TempDir,
    replace_root: bool,
) {
    if replace_root {
        std::fs::rename(root, dir.path().join("original")).unwrap();
        std::fs::create_dir(root).unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    } else {
        std::fs::remove_file(root.join("owner.lock")).unwrap();
    }
    cached(&root.join("owner.lock"), b"");
    cached(cache, b"replacement namespace");
}

async fn check_replacement(
    pending: tokio::net::TcpStream,
    child: &mut Process,
    address: std::net::SocketAddr,
    cache: &std::path::Path,
    root: &std::path::Path,
) {
    respond(pending, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::read(cache).unwrap(), b"replacement namespace");
    assert!(!root.join("rules.json.blazecore-update.tmp").exists());
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}
