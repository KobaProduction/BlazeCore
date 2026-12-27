use super::*;
use std::io::Write;
use std::os::unix::{ffi::OsStrExt, process::ExitStatusExt};

pub(super) async fn signal_actions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("blocked.json");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for mode in ["check", "--dry-run"] {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            check_signal(&path, mode, signal).await;
        }
    }
}

pub(super) async fn interrupt() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("startup.json");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for signal in [Some(libc::SIGINT), Some(libc::SIGTERM), None] {
        interrupt_start(&path, signal).await;
    }
}

pub(super) async fn queued() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("server.json");
    std::fs::write(
        &config,
        r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#,
    )
    .unwrap();
    let pipe = directory.path().join("blocked.json");
    let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut process = super::super::Process::start(&pipe, &[config.to_str().unwrap()]);
    block_start(&directory, &config, &pipe).await;

    process.wait_for("Servers ready").await;
    process.wait_for("Reload rejected").await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

async fn block_start(
    directory: &tempfile::TempDir,
    config: &std::path::Path,
    pipe: &std::path::Path,
) {
    let mut writer = config_pipe_writer(pipe).await;

    // The second read holds startup open after the first config has been loaded.
    std::fs::write(config, "invalid configuration").unwrap();
    writer.write_all(br#"{"version":1}"#).unwrap();
    let replacement = directory.path().join("replacement.json");
    std::fs::write(&replacement, r#"{"version":1}"#).unwrap();
    std::fs::rename(&replacement, pipe).unwrap();
    drop(writer);
}

async fn check_signal(path: &std::path::Path, mode: &str, signal: i32) {
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut process = super::super::Process::from_child(child);
    process.wait_for("Starting dry run.").await;
    // Opening the writer proves validation reached the blocking configuration read.
    let writer = config_pipe_writer(path).await;
    process.signal(signal);
    assert_eq!(process.exit().await.signal(), Some(signal), "{mode}");
    drop(writer);
}

async fn interrupt_start(path: &std::path::Path, signal: Option<i32>) {
    let mut process = super::super::Process::start(path, &["--no-reload"]);
    let mut writer = config_pipe_writer(path).await;
    if let Some(signal) = signal {
        process.signal(signal);
        assert!(process.exit().await.success());
        drop(writer);
    } else {
        writer
                .write_all(br#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#)
                .unwrap();
        drop(writer);
        process.wait_for("Servers ready").await;
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
    }
}
