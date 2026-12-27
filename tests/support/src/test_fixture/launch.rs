use super::*;
/// Helper to start a blazecore proxy server
pub fn start_blazecore_server(
    config: &str,
) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    start_blazecore_server_internal(config, false)
}

/// Helper to start a blazecore proxy server with sudo (for TUN tests)
///
/// This allows running `cargo test` directly without needing to run the
/// entire test binary with sudo. Only the blazecore process runs as root.
pub fn start_blazecore_server_with_sudo(
    config: &str,
) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    start_blazecore_server_internal(config, true)
}

#[must_use = "the route is removed when its guard is dropped"]
pub struct RouteGuard {
    destination: String,
    device: String,
    family: &'static str,
}

pub fn add_route_via_device(destination: &str, device: &str) -> std::io::Result<RouteGuard> {
    let address = destination.split('/').next().unwrap_or(destination);
    let address: std::net::IpAddr = address
        .parse()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let family = if address.is_ipv6() { "-6" } else { "-4" };
    let output = route(family, "add", destination, device)?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "failed to add route {destination} via {device}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(RouteGuard {
        destination: destination.to_string(),
        device: device.to_string(),
        family,
    })
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        match route(self.family, "del", &self.destination, &self.device) {
            Ok(output) if !output.status.success() => eprintln!(
                "[TUN] Failed to remove route {} via {}: {}",
                self.destination,
                self.device,
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => eprintln!(
                "[TUN] Failed to invoke route cleanup for {} via {}: {}",
                self.destination, self.device, error
            ),
            _ => {}
        }
    }
}

fn start_blazecore_server_internal(
    config: &str,
    use_sudo: bool,
) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    let config_file = write_blazecore_config(config)?;
    let config_path = config_file.path().to_owned();

    let blazecore_bin = find_blazecore_binary()?;

    let rust_log = std::env::var("RUST_LOG").unwrap_or_else(|_| "debug".to_string());
    let guard = if use_sudo {
        spawn_privileged_process(&blazecore_bin, "sudo-blazecore", |command| {
            configure(command, &config_path, &rust_log);
        })?
    } else {
        let mut command = Command::new(&blazecore_bin);
        configure(&mut command, &config_path, &rust_log);
        let child = command.spawn()?;
        ProcessGuard::new(child, "blazecore")
    };

    Ok((guard, config_file))
}

pub fn find_blazecore_binary() -> std::io::Result<PathBuf> {
    for variable in ["BLAZECORE_TEST_BLAZECORE_BIN", "CARGO_BIN_EXE_blazecore"] {
        if let Some(path) = std::env::var_os(variable) {
            return Ok(path.into());
        }
    }

    let mut path = std::env::current_exe()?;
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.push(format!("blazecore{}", std::env::consts::EXE_SUFFIX));
    if path.is_file() {
        return Ok(path);
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "blazecore test binary not found; set BLAZECORE_TEST_BLAZECORE_BIN",
    ))
}

/// Find naive binary (NaiveProxy client) in common locations
pub fn find_naive_binary() -> Option<String> {
    let locations = vec![
        format!("{}/naive/naive", std::env::var("HOME").unwrap_or_default()),
        "/usr/local/bin/naive".to_string(),
        "/usr/bin/naive".to_string(),
        "naive".to_string(),
    ];

    eprintln!("[DEBUG] Searching for naive binary...");

    for location in &locations {
        if std::path::Path::new(location).exists() {
            eprintln!("[DEBUG] Found naive at: {}", location);
            return Some(location.clone());
        }
    }
    naive_from_path()
}

fn naive_from_path() -> Option<String> {
    // Try which command
    if let Ok(output) = Command::new("which").arg("naive").output()
        && output.status.success()
    {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            eprintln!("[DEBUG] Found naive via which: {}", path);
            return Some(path);
        }
    }

    eprintln!("[DEBUG] naive binary not found");
    None
}

/// Resolve a test host inside sing-box, including its embedded Cronet resolver.
pub fn singbox_fixture_hosts(host: &str, address: &str) -> serde_json::Value {
    let mut predefined = serde_json::json!({"localhost": ["127.0.0.1"]});
    predefined[host] = serde_json::json!([address]);
    serde_json::json!({"servers": [{"type": "hosts", "predefined": predefined}]})
}

/// Find caddy binary (with forwardproxy for NaiveProxy server) in common locations
pub fn find_naive_caddy_binary() -> Option<String> {
    if let Ok(binary) = std::env::var("BLAZECORE_TEST_NAIVE_CADDY_BIN") {
        return Some(binary);
    }
    let locations = vec![
        format!("{}/naive/caddy", std::env::var("HOME").unwrap_or_default()),
        "/usr/local/bin/caddy-naive".to_string(),
        "/usr/bin/caddy-naive".to_string(),
    ];

    eprintln!("[DEBUG] Searching for naive caddy binary...");
    for location in locations {
        if forward_proxy(&location) {
            eprintln!("[DEBUG] Found naive caddy at: {}", location);
            return Some(location);
        }
    }

    eprintln!("[DEBUG] naive caddy binary not found");
    None
}

/// Helper to start a naive client proxy
pub fn start_naive_client(
    config: &str,
) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    eprintln!("========== NAIVE CLIENT CONFIG ==========");
    eprintln!("{}", config);
    eprintln!("========== END CONFIG ==========");

    let naive_bin = find_naive_binary().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "naive binary not found")
    })?;
    let config_file = write_naive_config(config)?;
    let config_path = config_file.path().to_owned();

    let child = Command::new(&naive_bin)
        .arg(&config_path)
        .arg("--log")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;

    let guard = ProcessGuard::new(child, "naive".to_string());

    Ok((guard, config_file))
}

/// Helper to start a naive caddy server (forwardproxy)
pub fn start_naive_caddy_server(
    config: &str,
) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    eprintln!("========== NAIVE CADDY CONFIG ==========");
    eprintln!("{}", config);
    eprintln!("========== END CONFIG ==========");

    let caddy_bin = find_naive_caddy_binary().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "naive caddy binary not found")
    })?;
    let config_file = write_naive_config(config)?;

    let child = Command::new(&caddy_bin)
        .arg("run")
        .arg("--config")
        .arg(config_file.path())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;

    let guard = ProcessGuard::new(child, "caddy".to_string());

    Ok((guard, config_file))
}

fn route(
    family: &str,
    action: &str,
    destination: &str,
    device: &str,
) -> std::io::Result<std::process::Output> {
    Command::new("sudo")
        .args([
            "-n",
            "ip",
            family,
            "route",
            action,
            destination,
            "dev",
            device,
        ])
        .output()
}

fn write_blazecore_config(config: &str) -> std::io::Result<tempfile::NamedTempFile> {
    use std::io::Write;

    let config = crate::config::prepare(config)?;
    let mut config_file = tempfile::Builder::new().suffix(".json").tempfile()?;
    if config.contains("device_name") || config.contains("reality") || config.contains("vless") {
        eprintln!("========== BLAZECORE CONFIG ==========");
        eprintln!("{config}");
        eprintln!("========== END CONFIG ==========");
    }
    config_file.write_all(config.as_bytes())?;
    config_file.flush()?;
    Ok(config_file)
}

fn configure(command: &mut Command, config_path: &Path, rust_log: &str) {
    command
        .arg("-t")
        .arg("2")
        .arg("--no-reload")
        .arg(config_path)
        .env("RUST_LOG", rust_log)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
}

fn forward_proxy(location: &str) -> bool {
    Path::new(location).exists()
        && Command::new(location)
            .arg("list-modules")
            .output()
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("forward_proxy"))
}

fn write_naive_config(config: &str) -> std::io::Result<tempfile::NamedTempFile> {
    use std::io::Write;

    let mut config_file = tempfile::NamedTempFile::new()?;
    config_file.write_all(config.as_bytes())?;
    config_file.flush()?;
    Ok(config_file)
}
