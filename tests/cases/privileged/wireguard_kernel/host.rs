use super::*;

pub(super) fn run(program: impl AsRef<OsStr>, args: &[&str]) -> io::Result<String> {
    let output = Command::new(program.as_ref()).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{:?} {args:?}: {}",
            program.as_ref(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(super) fn wg(args: &[&str]) -> io::Result<String> {
    run(
        std::env::var_os("BLAZECORE_TEST_WG_BIN").unwrap_or_else(|| "wg".into()),
        args,
    )
}

pub(super) fn wg_with_input(args: &[&str], input: &[u8]) -> io::Result<()> {
    // Uses wg-quick's pipe pattern without requiring access to temporary files.
    let mut child =
        Command::new(std::env::var_os("BLAZECORE_TEST_WG_BIN").unwrap_or_else(|| "wg".into()))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
    let written = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "wg {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    written
}

pub(super) fn isolated_test(
    name: &str,
    cases: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    if let Some(parent) = std::env::var_os(PARENT_NETNS) {
        assert_ne!(
            namespace.as_os_str(),
            parent,
            "refusing to modify host networking"
        );
        let links: Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
        assert_eq!(links.as_array().unwrap().len(), 1);
        assert_eq!(links[0]["ifname"], "lo");
        run("ip", &["link", "set", "lo", "up"])?;
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async { timeout(Duration::from_secs(180), cases).await? });
    }
    launch_child(name, namespace)
}

pub(super) fn kernel_config(server: bool, endpoint: Option<SocketAddr>) -> KernelConfig {
    if server {
        KernelConfig {
            name: "wg0",
            local_key_seed: 42,
            peer_key_seed: 41,
            addresses: ["10.77.0.2/32", "fd77::2/128"],
            routes: ["10.88.0.1/32", "fd88::1/128"],
            endpoint,
        }
    } else {
        KernelConfig {
            name: "wg0",
            local_key_seed: 41,
            peer_key_seed: 42,
            addresses: ["10.77.0.1/32", "fd77::1/128"],
            routes: ["10.77.0.2/32", "fd77::2/128"],
            endpoint,
        }
    }
}

pub(super) fn apply_wireguard(config: &KernelConfig, psk: bool) -> io::Result<()> {
    let mut contents = Vec::new();
    writeln!(
        contents,
        "[Interface]\nPrivateKey={}\n[Peer]\nPublicKey={}\nAllowedIPs={}",
        config::key(config.local_key_seed),
        config::public(config.peer_key_seed),
        config.routes.join(",")
    )?;
    if psk {
        writeln!(contents, "PresharedKey={}", config::key(43))?;
    }
    if let Some(endpoint) = config.endpoint {
        writeln!(contents, "Endpoint={endpoint}")?;
    }
    wg_with_input(&["setconf", config.name, "/dev/stdin"], &contents)?;
    Ok(())
}

pub(super) fn configure_routes(config: &KernelConfig) -> io::Result<()> {
    let name = config.name;
    for (family, address, route) in [
        ("-4", config.addresses[0], config.routes[0]),
        ("-6", config.addresses[1], config.routes[1]),
    ] {
        let mut args = vec![family, "address", "add", address, "dev", name];
        if family == "-6" {
            args.push("nodad");
        }
        run("ip", &args)?;
        run("ip", &[family, "route", "add", route, "dev", name])?;
        let destination = route.split_once('/').unwrap().0;
        let lookup: Value =
            serde_json::from_str(&run("ip", &["-j", family, "route", "get", destination])?)?;
        assert_eq!(lookup[0]["dev"], name, "wrong kernel route: {lookup}");
        assert_ne!(lookup[0]["type"], "local", "traffic would bypass WireGuard");
    }
    Ok(())
}

fn launch_child(name: &str, namespace: std::path::PathBuf) -> io::Result<()> {
    // PID namespace teardown also kills BlazeCore if the test aborts or exceeds the deadline.
    let output = isolated_command()
        .arg(format!("{PARENT_NETNS}={}", namespace.display()))
        .arg(format!(
            "{PARENT_MOUNTNS}={}",
            std::fs::read_link("/proc/self/ns/mnt")?.display()
        ))
        .arg(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "isolated kernel WireGuard test failed: {}\n{}\n{}",
        output.status,
        stdout,
        String::from_utf8_lossy(&output.stderr),
    );
    Ok(())
}

fn isolated_command() -> Command {
    let mut command = Command::new("sudo");
    command
        .args(["-n", "-E", "--"])
        .args(["timeout", "--kill-after=5s", "210s"])
        .args([
            "unshare",
            "--net",
            "--mount",
            "--propagation",
            "private",
            "--pid",
            "--fork",
            "--kill-child",
            "--",
        ])
        .arg("env");
    command
}
