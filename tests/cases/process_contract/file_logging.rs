use super::*;

#[test]
fn file_logging_check_drains_without_enabling_stderr_or_leaking_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.json");
    let log = directory.path().join("check.log");
    let secret = "d55f24e6-5508-4fce-aeaf-858613a97e47";
    std::fs::write(
        &config,
        format!(
            include_str!(
                "file_logging/check_drains_without_enabling_stderr_or_leaking_credentials.json.in"
            ),
            secret = secret
        ),
    )
    .unwrap();
    check_output(&config, &log);
    let contents = std::fs::read_to_string(log).unwrap();
    assert!(contents.contains("force_aead"));
    assert!(!contents.contains(secret));
}

fn check_output(config: &std::path::Path, log: &std::path::Path) {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["check", "-t", "1", "-l"])
        .arg(log)
        .arg(config)
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
}

#[tokio::test]
async fn file_logging_flushes_both_sinks_on_sigterm() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.json");
    let first = directory.path().join("first.log");
    let second = directory.path().join("second.log");
    let address = available_address();
    prepare_sinks(&config, &first, address);
    let mut process = start_logging(&config, &first, &second).await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(b"\xff\x00").await.unwrap();
    stream.shutdown().await.unwrap();
    process.wait_for("finished with error").await;
    shutdown(&mut process);
    check_sinks(first, second);
}

fn prepare_sinks(config: &std::path::Path, first: &std::path::Path, address: std::net::SocketAddr) {
    std::fs::write(
        config,
        format!(
            include_str!("file_logging/flushes_both_sinks_on_sigterm.json.in"),
            address = address
        ),
    )
    .unwrap();
    std::fs::write(first, "previous record\n").unwrap();
}

async fn start_logging(
    config: &std::path::Path,
    first: &std::path::Path,
    second: &std::path::Path,
) -> Process {
    let mut process = Process::start(
        config,
        &[
            "--no-reload",
            "-l",
            first.to_str().unwrap(),
            "-l",
            second.to_str().unwrap(),
            "-l",
            "-",
        ],
    );
    process.wait_for("Servers ready").await;
    process
}

fn shutdown(process: &mut Process) {
    process.signal(libc::SIGTERM);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let pid = process.child.id();
        scope.spawn(|| tx.send(process.child.wait().unwrap()).unwrap());
        let status = rx.recv_timeout(Duration::from_secs(8));
        if status.is_err() {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        assert!(status.expect("CLI shutdown deadline exceeded").success());
    });
}

fn check_sinks(first: std::path::PathBuf, second: std::path::PathBuf) {
    let first = std::fs::read_to_string(first).unwrap();
    let second = std::fs::read_to_string(second).unwrap();
    assert!(first.starts_with("previous record\n"));
    assert_eq!(first.strip_prefix("previous record\n").unwrap(), second);
    assert!(second.contains("finished with error"));
    assert!(second.chars().all(|c| !c.is_control() || c == '\n'));
}

#[test]
fn file_logging_open_error_is_explicit_after_another_sink_started() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.log");
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("-l")
        .arg(&first)
        .arg("-l")
        .arg(directory.path())
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to open log file"));
    assert_eq!(std::fs::read(first).unwrap(), b"");
}
