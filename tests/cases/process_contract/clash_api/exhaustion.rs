use super::*;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

pub(super) async fn recover() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let address = available_address();
    let socket = directory.path().join("api.sock");
    let config = directory.path().join("config.json");
    write_controller(&config, address, &socket);
    let mut process = spawn(&config);
    wait_ready(&mut process, address, &socket).await;
    exhaust(&mut process, address, &socket).await;
    verify_recovery(address, &socket).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

fn write_controller(
    config: &std::path::Path,
    address: std::net::SocketAddr,
    socket: &std::path::Path,
) {
    std::fs::write(
        config,
        blazecore_test_support::config::to_string(&json!([
            {"clash_api_address":format!("0.0.0.0:{}",address.port()),"secret":SECRET},
            {"clash_api_path":socket,"secret":SECRET}
        ]))
        .unwrap(),
    )
    .unwrap();
}

fn spawn(config: &std::path::Path) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["-t", "1", "--no-reload"])
        .arg(config)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 48,
                rlim_max: 48,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Process::from_child(command.spawn().unwrap())
}

async fn wait_ready(
    process: &mut Process,
    address: std::net::SocketAddr,
    socket: &std::path::Path,
) {
    process
        .wait_for(&format!(
            "Starting Clash API controller at 0.0.0.0:{}",
            address.port()
        ))
        .await;
    process
        .wait_for(&format!(
            "Starting Clash API controller at {}",
            socket.display()
        ))
        .await;
    process.wait_for("Servers ready").await;
}

async fn exhaust(process: &mut Process, address: std::net::SocketAddr, socket: &std::path::Path) {
    let mut tcp = Vec::new();
    for _ in 0..64 {
        tcp.push(TcpStream::connect(address).await.unwrap());
    }
    process.wait_for("Clash API TCP accept failed").await;
    let unix = tokio::net::UnixStream::connect(socket).await.unwrap();
    process.wait_for("Clash API Unix accept failed").await;
    drop(tcp);
    drop(unix);
}

async fn verify_recovery(address: std::net::SocketAddr, socket: &std::path::Path) {
    assert_eq!(api(address, "GET", "/version", Value::Null).await.0, 200);
    let (status, _, _) = request_io(
        tokio::net::UnixStream::connect(socket).await.unwrap(),
        "GET",
        "/version",
        Value::Null,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    assert_eq!(status, 200);
}
