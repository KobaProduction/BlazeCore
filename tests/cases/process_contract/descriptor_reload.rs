use super::*;

pub(super) async fn rollback_failure() {
    let directory = tempfile::tempdir().unwrap();
    let parent = directory.path().join("old");
    std::fs::create_dir(&parent).unwrap();
    let socket = parent.join("listener.sock");
    let path = directory.path().join("config.json");
    save_unix_config(&path, &socket);
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    std::fs::remove_file(&socket).unwrap();
    std::fs::remove_dir(parent).unwrap();
    let partial = available_address();
    save_partial_config(&path, &directory, partial);
    child.signal(libc::SIGHUP);
    child.wait_for("rollback failed").await;
    assert_eq!(child.exit().await.code(), Some(1));
    std::net::TcpListener::bind(partial).unwrap();
}

fn save_unix_config(path: &std::path::Path, socket: &std::path::Path) {
    std::fs::write(
        path,
        format!(
            include_str!("templates/process/unix_listener.json.in"),
            serde_json::json!(socket)
        ),
    )
    .unwrap();
}

fn save_partial_config(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    partial: std::net::SocketAddr,
) {
    std::fs::write(
        path,
        format!(
            include_str!("templates/process/partial_unix_listener.json.in"),
            serde_json::json!(directory.path().join("missing/listener.sock")),
            partial = partial
        ),
    )
    .unwrap();
}

pub(super) async fn check_descriptor_tun_reload(initially_enabled: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_echo().await;
    let address = available_address();
    let config = save_initial(&path, address, echo.local_addr(), initially_enabled);
    let (mut child, mut peer) = start_with_descriptor(&path).await;
    check_failed_tun_activation_retains_descriptor(&path, &config, address, &mut child, &mut peer)
        .await;
    if !initially_enabled {
        check_unrelated_reload_retains_tun_descriptor(&path, address, &mut child, &mut peer).await;
    }
    let restored = forward(address, echo.local_addr());
    retire_device(&path, &mut child, config, restored, &mut peer).await;
}

async fn check_failed_tun_activation_retains_descriptor(
    path: &Path,
    config: &str,
    address: SocketAddr,
    child: &mut Process,
    peer: &mut std::os::unix::net::UnixStream,
) {
    // Proxy entries start first; a second TUN forces failure after descriptor adoption.
    let mut invalid: serde_json::Value = serde_json::from_str(config).unwrap();
    invalid["inbounds"]["invalid-device"] = serde_json::json!({
        "tun":{"device_fd":-1},"routing":"fixture-policy-1"
    });
    std::fs::write(path, invalid.to_string()).unwrap();
    child.signal(libc::SIGHUP);
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    let error = std::io::Read::read(peer, &mut [0])
        .expect_err("rejected reload closed the inherited TUN descriptor");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
}

async fn check_unrelated_reload_retains_tun_descriptor(
    path: &Path,
    address: SocketAddr,
    child: &mut Process,
    peer: &mut std::os::unix::net::UnixStream,
) {
    // Commit an unrelated configuration after the first attempt to activate this TUN failed.
    let other_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::fs::write(path, forward(address, other_target.local_addr().unwrap())).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    timeout(
        Duration::from_secs(2),
        connect_new_target(address, &other_target),
    )
    .await
    .expect("unrelated reload did not activate the new forward target");
    assert_descriptor_open(peer);
}

fn save_initial(
    path: &Path,
    address: SocketAddr,
    target: SocketAddr,
    initially_enabled: bool,
) -> String {
    let mut config: serde_json::Value = serde_json::from_str(&forward(address, target)).unwrap();
    config["inbounds"]["device"] = serde_json::json!({
        "tun":{"device_fd":0},"routing":"fixture-policy-1"
    });
    let config = config.to_string();
    let initial = if initially_enabled {
        config.clone()
    } else {
        forward(address, target)
    };
    std::fs::write(path, initial).unwrap();
    config
}

async fn start_with_descriptor(path: &Path) -> (Process, std::os::unix::net::UnixStream) {
    use std::os::fd::OwnedFd;
    let (peer, device) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1", "--no-reload", "--inherit-tun-fd", "0"])
        .arg(path)
        .stdin(Stdio::from(OwnedFd::from(device)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Process::from_child(child);
    child.wait_for("Servers ready").await;
    (child, peer)
}

async fn retire_device(
    path: &Path,
    child: &mut Process,
    config: String,
    forward_config: String,
    peer: &mut std::os::unix::net::UnixStream,
) {
    std::fs::write(path, config).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    std::fs::write(path, forward_config).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    assert_eq!(std::io::Read::read(peer, &mut [0]).unwrap(), 0);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn connect_new_target(address: std::net::SocketAddr, other_target: &tokio::net::TcpListener) {
    let mut client = TcpStream::connect(address).await.unwrap();
    let (mut target, _) = other_target.accept().await.unwrap();
    target.write_all(b"new").await.unwrap();
    let mut received = [0; 3];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"new");
}

async fn start_echo() -> blazecore_test_support::test_servers::TestServer {
    blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap()
}

fn assert_descriptor_open(peer: &mut std::os::unix::net::UnixStream) {
    peer.set_nonblocking(true).unwrap();
    let observation = std::io::Read::read(peer, &mut [0]);
    peer.set_nonblocking(false).unwrap();
    assert_eq!(
        observation
            .expect_err("unrelated reload closed a descriptor before its first successful use")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}
