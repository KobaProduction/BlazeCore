use super::*;

#[cfg(windows)]
pub(super) fn windows_check() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tun.json");
    std::fs::write(
        &path,
        r#"{"version":1,"inbounds":{"tun":{"tun":{"device_name":"BlazeCore test","address":"192.0.2.17","netmask":"255.255.255.240"},"routing":"direct"}},"routing":{"direct":{"default":{"type":"route","target":"direct"}}}}"#,
    )
    .unwrap();
    let output = check_windows(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Configuration valid"));

    std::fs::write(&path, r#"{"version":1,"inbounds":{"tun":{"tun":{"address":"192.0.2.17","device_fd":12},"routing":"direct"}},"routing":{"direct":{"default":{"type":"route","target":"direct"}}}}"#).unwrap();
    let output = check_windows(&path);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("creates its own device"));
}

#[cfg(target_os = "linux")]
pub(super) async fn coverage_stop() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.json");
    std::fs::write(&config, forward(available_address(), available_address())).unwrap();
    let mut process = Process::start(&config, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    let pid = process.child.id();
    if std::env::var_os("BLAZECORE_TEST_GRACEFUL_STOP").is_some() {
        drop(process);
    } else {
        process.stop(true);
        assert!(process.child.wait().unwrap().success());
    }
    check_profiles(pid);
}

#[cfg(target_os = "linux")]
fn check_profiles(pid: u32) {
    if let Some(pattern) = std::env::var_os("LLVM_PROFILE_FILE") {
        let parent = Path::new(&pattern).parent().unwrap();
        let profiles: Vec<_> = std::fs::read_dir(parent)
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.contains(&format!("-{pid}-")) && name.ends_with(".profraw")
            })
            .collect();
        assert!(
            !profiles.is_empty(),
            "subprocess {pid} did not flush a profile"
        );
        for profile in profiles {
            assert!(profile.metadata().unwrap().len() > 0);
        }
    }
}

#[cfg(unix)]
pub(super) async fn tun_worker() {
    for fail_at_startup in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        let address = available_address();
        std::fs::write(
            &path,
            format!(
                include_str!("templates/process/failed_tun.json.in"),
                address = address
            ),
        )
        .unwrap();
        run_worker(&path, address, fail_at_startup).await;
    }
}

#[cfg(windows)]
fn check_windows(path: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap()
}

#[cfg(unix)]
fn start_tun(path: &Path, tun: std::os::unix::net::UnixStream) -> Process {
    use std::os::fd::OwnedFd;
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1"])
        .arg(path)
        .stdin(Stdio::from(OwnedFd::from(tun)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Process::from_child(child)
}

#[cfg(unix)]
async fn run_worker(path: &Path, address: SocketAddr, fail_at_startup: bool) {
    let (peer, tun) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut peer = Some(peer);
    if fail_at_startup {
        peer.take();
    }
    let mut process = start_tun(path, tun);
    if !fail_at_startup {
        process.wait_for("Servers ready").await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        peer.take();
    }
    process.wait_for("TUN device closed (EOF)").await;
    assert!(!process.exit().await.success());
    std::net::TcpListener::bind(address).unwrap();
}
