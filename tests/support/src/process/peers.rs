use super::*;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SingBoxCapability {
    Standard,
    NaiveOutbound,
}

pub fn find_singbox_binary() -> io::Result<PathBuf> {
    find_singbox_binary_with(SingBoxCapability::Standard)
}

pub fn find_singbox_naive_binary() -> io::Result<PathBuf> {
    find_singbox_binary_with(SingBoxCapability::NaiveOutbound)
}

pub fn find_singbox_binary_with(capability: SingBoxCapability) -> io::Result<PathBuf> {
    let override_name = match capability {
        SingBoxCapability::Standard => "BLAZECORE_TEST_SING_BOX_BIN",
        SingBoxCapability::NaiveOutbound => "BLAZECORE_TEST_SING_BOX_NAIVE_BIN",
    };
    if let Some(path) = std::env::var_os(override_name) {
        return checked_override(path, override_name, capability);
    }
    if capability == SingBoxCapability::NaiveOutbound
        && let Some(path) = std::env::var_os("BLAZECORE_TEST_SING_BOX_BIN")
    {
        return checked_override(path, "BLAZECORE_TEST_SING_BOX_BIN", capability);
    }
    let candidates = singbox_candidates(capability);
    search_singbox(candidates, capability, override_name)
}

fn singbox_candidates(capability: SingBoxCapability) -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut candidates = Vec::new();
    if capability == SingBoxCapability::NaiveOutbound {
        candidates.push(PathBuf::from("/sing-box/sing-box-naive"));
    }
    candidates.extend([
        PathBuf::from("/sing-box/sing-box"),
        PathBuf::from("sing-box"),
    ]);
    if let Some(home) = home {
        candidates.push(home.join("go/bin/sing-box"));
        candidates.push(home.join(".asdf/shims/sing-box"));
    }
    candidates.extend([
        PathBuf::from("/usr/local/bin/sing-box"),
        PathBuf::from("/usr/bin/sing-box"),
    ]);
    candidates
}

fn search_singbox(
    candidates: Vec<PathBuf>,
    capability: SingBoxCapability,
    override_name: &str,
) -> io::Result<PathBuf> {
    let mut failures = Vec::new();
    for path in candidates {
        match validate_singbox_binary(&path, capability) {
            Ok(version) => {
                eprintln!(
                    "[SING_BOX] Using {} ({})",
                    path.display(),
                    version.lines().next().unwrap_or("version unknown")
                );
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => failures.push(format!("{}: {error}", path.display())),
        }
    }
    missing_singbox(failures, capability, override_name)
}

fn missing_singbox(
    failures: Vec<String>,
    capability: SingBoxCapability,
    override_name: &str,
) -> io::Result<PathBuf> {
    let requirement = match capability {
        SingBoxCapability::Standard => "a working sing-box executable",
        SingBoxCapability::NaiveOutbound => "sing-box built with with_naive_outbound",
    };
    let details = if failures.is_empty() {
        String::new()
    } else {
        format!("; rejected candidates: {}", failures.join(", "))
    };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "could not find {requirement}; set {override_name} to an explicit executable{details}"
        ),
    ))
}

fn validate_singbox_binary(path: &Path, capability: SingBoxCapability) -> io::Result<String> {
    let version = singbox_version(path)?;
    if capability == SingBoxCapability::NaiveOutbound && !version.contains("with_naive_outbound") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "missing with_naive_outbound build tag",
        ));
    }
    Ok(version)
}

fn singbox_version(path: &std::path::Path) -> io::Result<String> {
    let output = Command::new(path).arg("version").output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "`{} version` failed: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }

    let version = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(version)
}

pub fn start_singbox_server(config: &str) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    start_singbox_server_with(config, SingBoxCapability::Standard, &[])
}

pub fn start_singbox_server_with(
    config: &str,
    capability: SingBoxCapability,
    environment: &[(&str, &str)],
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    let binary = find_singbox_binary_with(capability)?;
    start_singbox_server_with_binary(config, &binary, environment)
}

pub fn start_singbox_server_with_binary<K, V>(
    config: &str,
    binary: &Path,
    environment: &[(K, V)],
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)>
where
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    eprintln!("========== SING-BOX CONFIG ==========");
    eprintln!("{config}");
    eprintln!("========== END CONFIG ==========");
    let config_file = save_configuration(config)?;

    let mut command = Command::new(binary);
    command
        .arg("run")
        .arg("-c")
        .arg(config_file.path())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (name, value) in environment {
        command.env(name, value);
    }

    let child = command.spawn()?;
    Ok((ProcessGuard::new(child, "sing-box"), config_file))
}

fn save_configuration(config: &str) -> io::Result<tempfile::NamedTempFile> {
    let mut config_file = tempfile::NamedTempFile::new()?;
    config_file.write_all(config.as_bytes())?;
    config_file.flush()?;
    Ok(config_file)
}

pub fn find_mihomo_binary() -> io::Result<PathBuf> {
    if let Some(path) = std::env::var_os("BLAZECORE_TEST_MIHOMO_BIN") {
        let path = PathBuf::from(path);
        validate_mihomo_binary(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "invalid BLAZECORE_TEST_MIHOMO_BIN value {}: {error}",
                    path.display()
                ),
            )
        })?;
        return Ok(path);
    }
    let candidates = mihomo_candidates();
    search_mihomo(candidates)
}

fn mihomo_candidates() -> Vec<PathBuf> {
    let mut candidates = vec![PathBuf::from("mihomo")];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        candidates.push(home.join("go/bin/mihomo"));
        candidates.push(home.join(".asdf/shims/mihomo"));
    }
    candidates.extend([
        PathBuf::from("/usr/local/bin/mihomo"),
        PathBuf::from("/usr/bin/mihomo"),
    ]);
    candidates
}

fn search_mihomo(candidates: Vec<PathBuf>) -> io::Result<PathBuf> {
    for path in candidates {
        match validate_mihomo_binary(&path) {
            Ok(version) => {
                eprintln!(
                    "[MIHOMO] Using {} ({})",
                    path.display(),
                    version.lines().next().unwrap_or("version unknown")
                );
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "could not find a working mihomo executable; set BLAZECORE_TEST_MIHOMO_BIN",
    ))
}

fn validate_mihomo_binary(path: &Path) -> io::Result<String> {
    let output = Command::new(path).arg("-v").output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "`{} -v` failed: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

pub async fn start_mihomo_server(
    config: &str,
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    start_mihomo_server_with_env(config, &[]).await
}

pub async fn start_mihomo_server_with_env(
    config: &str,
    environment: &[(&str, &str)],
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    let config_file = save_configuration(config)?;

    let startup_directory = tempfile::tempdir()?;
    let ready_file = startup_directory.path().join("ready");
    let (post_up, ready_path) = mihomo_marker(&ready_file);
    // Mihomo accepts SOCKS connections before enabling routing; post-up runs afterward.
    let child = Command::new(find_mihomo_binary()?)
        .envs(environment.iter().copied())
        .arg("-f")
        .arg(config_file.path())
        .args(["-post-up", post_up])
        .env("BLAZECORE_TEST_MIHOMO_READY", ready_path)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut guard = ProcessGuard::new(child, "mihomo");
    wait_for_mihomo_startup(guard.child_mut(), &ready_file, Duration::from_secs(10)).await?;
    Ok((guard, config_file))
}

fn mihomo_marker(ready_file: &std::path::Path) -> (&'static str, OsString) {
    if cfg!(windows) {
        // Go escapes argument quotes for a CRT parser, but cmd.exe needs literal quotes.
        let mut quoted_path = OsString::from("\"");
        quoted_path.push(ready_file);
        quoted_path.push("\"");
        ("echo ready>%BLAZECORE_TEST_MIHOMO_READY%", quoted_path)
    } else {
        (
            "printf ready > \"$BLAZECORE_TEST_MIHOMO_READY\"",
            ready_file.as_os_str().to_owned(),
        )
    }
}

pub(super) async fn wait_for_mihomo_startup(
    process: &mut Child,
    ready_file: &Path,
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, watch_mihomo(process, ready_file))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Mihomo routing did not become ready",
            )
        })?
}

fn checked_override(
    path: OsString,
    override_name: &str,
    capability: SingBoxCapability,
) -> io::Result<PathBuf> {
    let path = PathBuf::from(path);
    validate_singbox_binary(&path, capability).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("invalid {override_name} value {}: {error}", path.display()),
        )
    })?;
    Ok(path)
}

async fn watch_mihomo(process: &mut Child, ready_file: &std::path::Path) -> io::Result<()> {
    loop {
        if let Some(status) = process.try_wait()? {
            return Err(io::Error::other(format!(
                "Mihomo exited before routing became ready: {status}"
            )));
        }
        match std::fs::read_to_string(ready_file) {
            Ok(contents) if contents.trim() == "ready" => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
