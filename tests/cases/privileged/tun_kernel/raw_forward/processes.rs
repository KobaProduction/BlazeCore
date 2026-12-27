use super::*;

pub(super) fn start_peer(
    pid: u32,
    dir: &Path,
    family: &Family,
    provider: Provider,
) -> io::Result<(ProcessGuard, PathBuf)> {
    let path = dir.join("peer.json");
    let mut server = crate::wireguard_support::server(PEER_PORT);
    server["address"] = json!(family.peer_endpoint().to_string());
    server["rules"] = json!([{"masks": [family.protected_cidr], "action": "allow"}]);
    provider.apply(&mut server["protocol"]);
    fs::write(
        &path,
        blazecore_test_support::config::to_string(&[server]).unwrap(),
    )?;
    let binary = peer_binary()?;
    let mut command = peer_command(pid);
    command
        .arg(binary)
        .args(["-t", "1", "--no-reload"])
        .arg(path);
    spawn_logged(&mut command, dir, "raw-tun-peer")
}

pub(super) fn start_core(
    path: &Path,
    dir: &Path,
    fd: OwnedFd,
) -> io::Result<(ProcessGuard, PathBuf)> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["-t", "1", "--no-reload", "--inherit-tun-fd", "0"])
        .arg(path)
        .stdin(Stdio::from(fd));
    spawn_logged(&mut command, dir, "raw-tun-core")
}

fn spawn_logged(
    command: &mut Command,
    dir: &Path,
    name: &str,
) -> io::Result<(ProcessGuard, PathBuf)> {
    let log = dir.join(format!("{name}.log"));
    let file = File::create(&log)?;
    let child = command
        .env("RUST_LOG", "info")
        .stdout(file.try_clone()?)
        .stderr(file)
        .spawn()?;
    Ok((ProcessGuard::new(child, name), log))
}

pub(super) async fn wait_for_log(
    process: &mut ProcessGuard,
    path: &Path,
    expected: &str,
) -> io::Result<()> {
    let result = timeout(Duration::from_secs(12), async {
        loop {
            if fs::read_to_string(path)?.contains(expected) {
                return Ok(());
            }
            if let Some(status) = process.try_wait()? {
                return Err(io::Error::other(format!("process exited early: {status}")));
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    result
        .unwrap_or_else(|_| Err(io::Error::other("process log deadline elapsed")))
        .map_err(|error| log_failure(path, expected, error))
}

fn log_failure(path: &Path, expected: &str, error: io::Error) -> io::Error {
    io::Error::other(format!(
        "expected {expected:?}: {error}\n{}",
        fs::read_to_string(path).unwrap_or_default(),
    ))
}

pub(super) fn signal(process: &ProcessGuard, signal: libc::c_int) -> io::Result<()> {
    if unsafe { libc::kill(process.id() as libc::pid_t, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) async fn stop_core(core: &mut ProcessGuard) -> io::Result<()> {
    signal(core, libc::SIGTERM)?;
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = core.try_wait()? {
                assert!(
                    status.success(),
                    "raw TUN core failed during stop: {status}"
                );
                return Ok(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

fn peer_binary() -> io::Result<PathBuf> {
    Ok(match std::env::var_os("BLAZECORE_RAW_TEST_PEER_BIN") {
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "BLAZECORE_RAW_TEST_PEER_BIN must be an absolute path",
                ));
            }
            path
        }
        None => PathBuf::from(env!("CARGO_BIN_EXE_blazecore")),
    })
}

pub(super) fn start_echo(dir: &Path, here: &Path) -> io::Result<ProcessGuard> {
    let child = Command::new("unshare")
        .arg("--net")
        .arg(std::env::current_exe()?)
        .args(test_args())
        .env(ROLE, "echo")
        .env(PARENT_NET, here)
        .env(PEER_DIR, dir)
        .spawn()?;
    Ok(ProcessGuard::new(child, "raw-tun-echo"))
}
