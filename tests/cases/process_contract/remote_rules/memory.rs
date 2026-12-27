use super::*;

pub(super) async fn startup() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    duplicate_rules(&path, address, echo.local_addr(), &origin);
    offline(&path, &origin).await;
    let mut child = bootstrap(&path, origin, address).await;

    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    restart_offline(&path, &dir).await;
}

fn duplicate_rules(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
) {
    let mut value = write_memory_config(
        path,
        address,
        target,
        &format!("http://{}/rules.json?SECRET", origin.local_addr().unwrap()),
        "7d",
    );
    let duplicate = value[0]["rules"][0].clone();
    value[0]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(0, duplicate);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&value).unwrap(),
    )
    .unwrap();
}

async fn offline(path: &std::path::Path, origin: &tokio::net::TcpListener) {
    let offline = command(path, &["--dry-run"]).await;
    assert!(!offline.status.success());
    assert!(String::from_utf8_lossy(&offline.stderr).contains("offline checks never download"));
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}

async fn bootstrap(
    path: &std::path::Path,
    origin: tokio::net::TcpListener,
    address: std::net::SocketAddr,
) -> Process {
    let mut child = Process::start(path, &["--no-reload"]);
    let pending = request(&origin).await;
    assert!(TcpStream::connect(address).await.is_err());
    respond(pending, MISS).await;
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    drop(origin);
    child
}

async fn restart_offline(path: &std::path::Path, dir: &tempfile::TempDir) {
    let restarted = command(path, &["--no-reload"]).await;
    assert!(!restarted.status.success());
    assert!(!String::from_utf8_lossy(&restarted.stdout).contains("Servers ready"));
    assert!(!String::from_utf8_lossy(&restarted.stderr).contains("SECRET"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

pub(super) async fn refresh() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    configure_refresh(&path, address, echo.local_addr(), &origin);
    let (mut child, mut retained) = open_connection(&path, &origin, address).await;
    respond(request(&origin).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut retained).await;
    invalid_downloads(&origin, &mut child, address, &dir).await;
}

fn configure_refresh(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
) -> serde_json::Value {
    write_memory_config(
        path,
        address,
        target,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "1s",
    )
}

async fn open_connection(
    path: &std::path::Path,
    origin: &tokio::net::TcpListener,
    address: std::net::SocketAddr,
) -> (Process, TcpStream) {
    let mut child = Process::start(path, &["--no-reload"]);
    respond(request(origin).await, MISS).await;
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    (child, retained)
}

async fn invalid_downloads(
    origin: &tokio::net::TcpListener,
    child: &mut Process,
    address: std::net::SocketAddr,
    dir: &tempfile::TempDir,
) {
    respond(request(origin).await, BLOCK).await;
    respond(request(origin).await, b"SECRET invalid data").await;
    let pending = request(origin).await;
    quiet(child).await;
    blocked(address).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(pending);
}

pub(super) async fn recover() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = configure_refresh(&path, address, echo.local_addr(), &origin);
    let (mut child, mut retained) = open_connection(&path, &origin, address).await;
    let pending = request(&origin).await;
    break_config(&mut value, &path, &dir);
    check_rollback(pending, &mut child, address, &mut retained).await;
    repair(&mut value, &path);
    drop(origin);
    reload_offline(&mut child, address, &mut retained, &dir).await;
}

async fn reload_offline(
    child: &mut Process,
    address: std::net::SocketAddr,
    retained: &mut tokio::net::TcpStream,
    dir: &tempfile::TempDir,
) {
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(retained).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

fn break_config(value: &mut serde_json::Value, path: &std::path::Path, dir: &tempfile::TempDir) {
    value[0]["rules"][0]["update_interval"] = serde_json::json!("7d");
    value.as_array_mut().unwrap().push(serde_json::json!({
        "path": dir.path().join("missing/listener.sock"), "protocol": {"type": "socks"}
    }));
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(value).unwrap(),
    )
    .unwrap();
}

async fn check_rollback(
    pending: tokio::net::TcpStream,
    child: &mut Process,
    address: std::net::SocketAddr,
    retained: &mut tokio::net::TcpStream,
) {
    respond(pending, BLOCK).await;
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    roundtrip(retained).await;
}

fn repair(value: &mut serde_json::Value, path: &std::path::Path) {
    value.as_array_mut().unwrap().pop();
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(value).unwrap(),
    )
    .unwrap();
}
