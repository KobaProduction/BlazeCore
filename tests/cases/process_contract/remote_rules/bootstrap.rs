use super::*;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;
use std::os::unix::process::CommandExt;

pub(super) async fn edits() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let address = available_address();
    let mut value = configure(&path, address, echo.local_addr(), &origin, "7d");
    let mut child = Process::start(&path, &[]);
    let pending = request(&origin).await;
    value[1]["rules"][0]["action"] = serde_json::json!("allow");
    save(&path, &value);
    respond(pending, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    quiet(&mut child).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

pub(super) async fn nested() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let root = dir.path().join("missing/nested/cache");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure_nested(&path, address, &listener);
    check_offline(&path, &dir).await;
    let mut child = Process::start(&path, &[]);
    check_lease(&path, address, &listener).await;
    child.wait_for("Servers ready").await;
    assert_eq!(std::fs::read(root.join("rules.json")).unwrap(), BLOCK);
    blocked(address).await;
    quiet(&mut child).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    assert!(command(&path, &["--dry-run"]).await.status.success());
}

fn configure_nested(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
) {
    let mut value = configure(path, address, address, listener, "7d");
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("missing/nested/cache");
    value[1]["rules"][0]["path"] = serde_json::json!("missing/nested/cache/rules.json");
    save(path, &value);
}

async fn check_offline(path: &std::path::Path, dir: &tempfile::TempDir) {
    let dry_run = command(path, &["--dry-run"]).await;
    let check = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["check", "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    for output in [dry_run, check] {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("offline checks never download"));
    }
    assert!(!dir.path().join("missing").exists());
}

async fn check_lease(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
) {
    let pending = request(listener).await;
    assert!(TcpStream::connect(address).await.is_err());
    let output = command(path, &[]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already owned"));
    respond(pending, BLOCK).await;
}

pub(super) async fn restrictive() {
    // Root can bypass the filesystem access checks exercised here.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for mask in [0o200, 0o400, 0o600, 0o777] {
        check_mask(mask).await;
    }
}

pub(super) async fn completed() {
    for failure in ["download", "compile"] {
        check_failure(failure).await;
    }
}

async fn check_mask(mask: libc::mode_t) {
    let dir = directory();
    let root = dir.path().join("cache");
    std::fs::remove_dir(&root).unwrap();
    let path = dir.path().join("config.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure(&path, address, address, &listener, "7d");
    check_permissions(&path, &root, mask).await;
    let inbound = timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(inbound.is_err());
    let mut child = start_masked(&path, mask);
    respond(request(&listener).await, MISS).await;
    child.wait_for("Servers ready").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    assert!(command(&path, &["--dry-run"]).await.status.success());
}

async fn check_permissions(path: &std::path::Path, root: &std::path::Path, mask: libc::mode_t) {
    let mut child = start_masked(path, mask);
    child
        .wait_for(&format!(
            "rule_cache_dir {}: {}",
            root.display(),
            std::io::Error::from_raw_os_error(libc::EACCES),
        ))
        .await;
    assert!(!child.exit().await.success());
    let mode = std::fs::metadata(root).unwrap().mode() & 0o777;
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(u64::from(mode), 0o700 & !u64::from(mask));
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
}

async fn check_failure(failure: &str) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    configure_failure(&path, address, &listener, failure);
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&listener).await, BLOCK).await;
    if failure == "download" {
        respond(request(&listener).await, b"DOWNLOADED_SECRET").await;
    }
    assert!(!child.exit().await.success());
    assert_eq!(
        std::fs::read(dir.path().join("cache/rules.json")).unwrap(),
        BLOCK
    );
    assert!(!dir.path().join("cache/second.json").exists());
    assert!(TcpStream::connect(address).await.is_err());
    check_diagnostic(&mut child, failure).await;
}

fn configure_failure(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    listener: &tokio::net::TcpListener,
    failure: &str,
) {
    let mut value = configure(path, address, address, listener, "7d");
    let mut second = value[1]["rules"][0].clone();
    second["path"] = serde_json::json!("cache/second.json");
    if failure == "download" {
        value[1]["rules"].as_array_mut().unwrap().push(second);
    } else {
        value[1]["rules"][0]["action"] = serde_json::json!("allow");
        // A missing route target fails during document loading. An undefined profile
        // is resolved when compiling the rules after the cache has been populated.
        value[1]["rules"][0]["anti_dpi"] = serde_json::json!("missing-profile");
    }
    save(path, &value);
}

async fn check_diagnostic(child: &mut Process, failure: &str) {
    let expected = if failure == "download" {
        "download failed BlazeCore rule validation"
    } else {
        "unknown anti_dpi profile"
    };
    let mut saw_failure = false;
    while let Some(line) = child.lines.recv().await {
        saw_failure |= line.contains(expected);
        assert!(!line.contains("DOWNLOADED_SECRET"), "{line}");
    }
    assert!(saw_failure, "missing diagnostic for {failure} failure");
}

fn start_masked(path: &std::path::Path, mask: libc::mode_t) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["-t", "1", "--no-reload"])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            libc::umask(mask);
            Ok(())
        });
    }
    Process::from_child(command.spawn().unwrap())
}
