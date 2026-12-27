use super::*;

fn configure_family(family: &Family, peer_pid: u32) -> io::Result<()> {
    add_address(
        &mut Command::new("ip"),
        family,
        family.client_underlay_cidr,
        CLIENT_IF,
    )?;
    let mut peer = peer_command(peer_pid);
    peer.arg("ip");
    add_address(&mut peer, family, family.peer_underlay_cidr, PEER_IF)?;
    let mut peer = peer_command(peer_pid);
    peer.arg("ip");
    add_address(&mut peer, family, family.allowed_cidr, "lo")?;
    let mut peer = peer_command(peer_pid);
    peer.arg("ip");
    add_address(&mut peer, family, family.blocked_cidr, "lo")?;

    Ok(())
}

pub(super) fn configure_underlay(peer_pid: u32) -> io::Result<()> {
    ip(&["link", "set", "lo", "up"])?;
    ip(&[
        "link", "add", CLIENT_IF, "type", "veth", "peer", "name", PEER_IF,
    ])?;
    ip(&["link", "set", PEER_IF, "netns", &peer_pid.to_string()])?;
    ip(&["link", "set", CLIENT_IF, "up"])?;
    peer_ip(peer_pid, &["link", "set", "lo", "up"])?;
    peer_ip(peer_pid, &["link", "set", PEER_IF, "up"])?;
    for family in &FAMILIES {
        configure_family(family, peer_pid)?;
    }
    Ok(())
}

fn add_address(command: &mut Command, family: &Family, cidr: &str, device: &str) -> io::Result<()> {
    command.args([family.flag, "address", "add", cidr, "dev", device]);
    if family.flag == "-6" {
        command.arg("nodad");
    }
    command_output(command).map(|_| ())
}

pub(super) fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    command_output(Command::new("ip").args(args))
}

pub(super) fn ip_status(args: &[&str]) -> io::Result<bool> {
    Ok(Command::new("ip").args(args).output()?.status.success())
}

pub(super) fn peer_command(pid: u32) -> Command {
    let mut command = Command::new("nsenter");
    command.args(["-t", &pid.to_string(), "-n", "--"]);
    command
}

fn peer_ip(pid: u32, args: &[&str]) -> io::Result<Vec<u8>> {
    command_output(peer_command(pid).arg("ip").args(args))
}

fn command_output(command: &mut Command) -> io::Result<Vec<u8>> {
    let result = command.output()?;
    if result.status.success() {
        Ok(result.stdout)
    } else {
        Err(io::Error::other(format!(
            "{command:?} exited {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr),
        )))
    }
}

pub(super) fn configure_tun(family: &Family) -> io::Result<()> {
    ip(&["link", "set", TUN, "mtu", "1408", "up"])?;
    add_address(&mut Command::new("ip"), family, family.client_cidr, TUN)?;
    protect_route(family)?;
    ip(&[
        family.flag,
        "route",
        "replace",
        "unreachable",
        family.protected_cidr,
        "metric",
        "200",
    ])?;
    verify_tun(family)
}

fn protect_route(family: &Family) -> io::Result<()> {
    ip(&[
        family.flag,
        "route",
        "add",
        family.protected_cidr,
        "dev",
        TUN,
        "src",
        family.client_ip,
        "metric",
        "100",
    ])?;
    Ok(())
}

fn verify_tun(family: &Family) -> io::Result<()> {
    let inner: Value =
        serde_json::from_slice(&ip(&[family.flag, "-j", "route", "get", family.allowed])?)?;
    assert_eq!(inner[0]["dev"], TUN);
    assert_eq!(inner[0]["prefsrc"], family.client_ip);
    assert_ne!(inner[0]["type"], "local");
    let outer: Value = serde_json::from_slice(&ip(&[
        family.flag,
        "-j",
        "route",
        "get",
        family.peer_underlay,
    ])?)?;
    assert_eq!(outer[0]["dev"], CLIENT_IF);
    let default: Value =
        serde_json::from_slice(&ip(&[family.flag, "-j", "route", "show", "default"])?)?;
    assert!(default.as_array().unwrap().is_empty());
    Ok(())
}

pub(super) fn verify_private_namespace(here: &Path) -> io::Result<()> {
    let parent_net = std::env::var_os(PARENT_NET).expect("missing parent network namespace");
    let parent_user = std::env::var_os(PARENT_USER).expect("missing parent user namespace");
    assert_ne!(
        here,
        Path::new(&parent_net),
        "refusing to alter host networking"
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/user")?,
        PathBuf::from(parent_user),
        "test must run in its private user namespace",
    );
    let links: Value = serde_json::from_slice(&ip(&["-j", "link", "show"])?)?;
    assert_eq!(links.as_array().unwrap().len(), 1);
    assert_eq!(links[0]["ifname"], "lo");
    Ok(())
}
