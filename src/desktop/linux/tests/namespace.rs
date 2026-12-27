use super::*;
const PARENT: &str = "BLAZECORE_MANAGED_PARENT_NETNS";
const MOUNT: &str = "BLAZECORE_MANAGED_PARENT_MOUNTNS";
const AUTO_H3: &str = "BLAZECORE_MANAGED_AUTO_H3";
pub(super) fn exercise() -> io::Result<()> {
    let auto_h3 = std::env::var(AUTO_H3).as_deref() == Ok("1");
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    if std::env::var_os("BLAZECORE_ORPHAN_HELPER").is_some() {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return runtime()?.block_on(orphan());
    }
    if let Some(config) = std::env::var_os("BLAZECORE_MANAGED_PROCESS_CONFIG") {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return runtime()?.block_on(run_process(config));
    }
    if std::env::var_os("BLAZECORE_RESOLVED_FOREIGN").is_some() {
        assert_ne!(namespace.as_os_str(), std::env::var_os(PARENT).unwrap());
        return runtime()?.block_on(foreign_resolver());
    }
    match std::env::var_os(PARENT) {
        Some(parent) => isolated(&namespace, parent, auto_h3),
        None => run_matrix(&namespace, auto_h3),
    }
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
pub(super) async fn orphan() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut session = Session::prepare(spec(false), &resources).await?;
    session.prepare_network().await?;
    let batch = serde_json::to_vec(&nft::replace(
        &session.record.table(),
        session.firewall_policy(true),
    ))?;
    command::run(session.journal.lease(), "/bin/sh", &["-c",
                    "cat > /run/helper.batch; echo $$ > /run/helper.pid; kill -STOP $$; exec nft -j -f /run/helper.batch"], &batch).await?;
    Ok(())
}
async fn run_process(config: std::ffi::OsString) -> io::Result<()> {
    crate::process::run(
        vec![config.to_string_lossy().into_owned()],
        crate::process::RunPolicy {
            dry_run: false,
            no_reload: true,
        },
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Native,
    )
    .await
}
async fn foreign_resolver() -> io::Result<()> {
    let mut spec = spec(true);
    spec.auto_dns = true;
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut session = Session::prepare(spec, &resources).await?;
    assert!(session.resolved.is_none());
    session.prepare_network().await?;
    assert_eq!(session.record.ifindex, Some(3));
    session.activate().await?;
    assert!(!session.record.dns_pending);
    session.deactivate().await?;
    let retained = simulate_pending_dns(session)?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_detached()?;
    drop(retained);
    Ok(())
}
fn simulate_pending_dns(mut session: Session) -> io::Result<Arc<Ingress>> {
    session.record.dns_pending = true;
    session.journal.save(&session.record)?;
    Ok(session.ingress().unwrap())
}
fn assert_detached() -> io::Result<()> {
    let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
    assert!(
        !links
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["ifname"] == "blazecore0")
    );
    Ok(())
}
pub(super) fn isolated(
    namespace: &std::path::Path,
    parent: std::ffi::OsString,
    auto_h3: bool,
) -> io::Result<()> {
    verify_namespaces(namespace, parent)?;
    create_peer()?;
    configure_native()?;
    configure_peer()?;
    if auto_h3 {
        return runtime()?.block_on(outbound_profile::automatic_http3());
    }
    configure_loopback()?;
    runtime()?.block_on(capture(host_ipv6_settings()?))
}
fn verify_namespaces(namespace: &std::path::Path, parent: std::ffi::OsString) -> io::Result<()> {
    assert_ne!(
        namespace.as_os_str(),
        parent,
        "refusing to alter host networking"
    );
    assert_ne!(
        std::fs::read_link("/proc/self/ns/mnt")?.as_os_str(),
        std::env::var_os(MOUNT).unwrap()
    );
    let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
    assert_eq!(links.as_array().unwrap().len(), 1);
    assert_eq!(links[0]["ifname"], "lo");
    Ok(())
}
fn create_peer() -> io::Result<()> {
    run(
        "mount",
        &["-t", "tmpfs", "-o", "size=16m,mode=755", "tmpfs", "/run"],
    )?;
    run("ip", &["link", "set", "lo", "up"])?;
    run("ip", &["netns", "add", "peer"])?;
    run(
        "ip",
        &[
            "link", "add", "native0", "type", "veth", "peer", "name", "remote0",
        ],
    )?;
    run("ip", &["link", "set", "remote0", "netns", "peer"])?;
    Ok(())
}
fn configure_native() -> io::Result<()> {
    run("ip", &["link", "set", "native0", "up"])?;
    run("ip", &["addr", "add", "192.0.2.1/24", "dev", "native0"])?;
    run(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            "fd00:1::1/64",
            "dev",
            "native0",
            "nodad",
        ],
    )?;
    run("ip", &["route", "add", "default", "via", "192.0.2.2"])?;
    run("ip", &["-6", "route", "add", "default", "via", "fd00:1::2"])?;
    Ok(())
}
const PEER_NETWORK: &[&[&str]] = &[
    &["link", "set", "lo", "up"],
    &["link", "set", "remote0", "up"],
    &["addr", "add", "192.0.2.2/24", "dev", "remote0"],
    &[
        "-6",
        "addr",
        "add",
        "fd00:1::2/64",
        "dev",
        "remote0",
        "nodad",
    ],
    &["addr", "add", "198.51.100.2/32", "dev", "lo"],
    &["-6", "addr", "add", "fd00:2::2/128", "dev", "lo", "nodad"],
];
fn configure_peer() -> io::Result<()> {
    for arguments in PEER_NETWORK {
        let mut args = vec!["-n", "peer"];
        args.extend_from_slice(arguments);
        run("ip", &args)?;
    }
    Ok(())
}
fn configure_loopback() -> io::Result<()> {
    let disabled = std::env::var("BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", disabled)?;
    let loopback_disabled = std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED").unwrap();
    std::fs::write(
        "/proc/sys/net/ipv6/conf/lo/disable_ipv6",
        &loopback_disabled,
    )?;
    if loopback_disabled == "1" {
        let addresses: serde_json::Value =
            serde_json::from_str(&run("ip", &["-6", "-j", "addr", "show", "lo"])?)?;
        assert!(
            addresses
                .as_array()
                .unwrap()
                .iter()
                .all(|link| link["addr_info"].as_array().unwrap().is_empty())
        );
    }
    Ok(())
}
pub(super) async fn capture(ipv6_settings: Vec<String>) -> io::Result<()> {
    readonly_ipv6_configuration().await?;
    owned_tun_ipv6_setting().await?;
    redirect_loopback_changes().await?;
    let missing = std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING").unwrap() == "1";
    let nonlocal = std::fs::read_to_string("/proc/sys/net/ipv6/ip_nonlocal_bind")?;
    if missing {
        std::fs::write("/proc/sys/net/ipv6/ip_nonlocal_bind", "1")?;
        run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
        drop(tokio::net::TcpListener::bind("[::1]:0").await?);
    }
    let result = run_capture().await?;
    if missing {
        restore_loopback(nonlocal)?;
    }
    assert_eq!(host_ipv6_settings()?, ipv6_settings);
    result
}
async fn run_capture() -> io::Result<io::Result<()>> {
    let mut daemons = resolved_fixture().await?;
    let result = tokio::time::timeout(Duration::from_secs(90), kernel_capture()).await?;
    for child in &mut daemons {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    Ok(result)
}
fn restore_loopback(nonlocal: String) -> io::Result<()> {
    assert_eq!(
        std::fs::read_to_string("/proc/sys/net/ipv6/ip_nonlocal_bind")?.trim(),
        "1"
    );
    run(
        "ip",
        &["-6", "addr", "add", "::1/128", "dev", "lo", "nodad"],
    )?;
    std::fs::write("/proc/sys/net/ipv6/ip_nonlocal_bind", nonlocal)?;
    Ok(())
}
fn run_matrix(namespace: &std::path::Path, auto_h3: bool) -> io::Result<()> {
    for (disabled, loopback_disabled, missing) in IP_MODES {
        let output = child(namespace, auto_h3, disabled, loopback_disabled, missing)?;
        check_child(&output, disabled, loopback_disabled, missing);
        if auto_h3 {
            print!("{}", String::from_utf8_lossy(&output.stdout));
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
            return Ok(());
        }
    }
    Ok(())
}
const IP_MODES: [(&str, &str, &str); 6] = [
    ("0", "0", "0"),
    ("1", "0", "0"),
    ("0", "1", "0"),
    ("1", "1", "0"),
    ("0", "0", "1"),
    ("1", "0", "1"),
];
const ISOLATE: &[&str] = &[
    "-n",
    "--",
    "timeout",
    "--kill-after=5s",
    "120s",
    "unshare",
    "--net",
    "--mount",
    "--propagation",
    "private",
    "--pid",
    "--mount-proc",
    "--fork",
    "--kill-child",
    "--",
    "env",
];
pub(super) fn child(
    namespace: &std::path::Path,
    auto_h3: bool,
    disabled: &str,
    loopback_disabled: &str,
    missing: &str,
) -> io::Result<std::process::Output> {
    let mut command = std::process::Command::new("sudo");
    command
        .args(ISOLATE)
        .arg(format!("{PARENT}={}", namespace.display()));
    command
        .arg(format!(
            "BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED={disabled}"
        ))
        .arg(format!(
            "BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED={loopback_disabled}"
        ))
        .arg(format!("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING={missing}"));
    run_child(command, auto_h3)
}
fn run_child(
    mut command: std::process::Command,
    auto_h3: bool,
) -> io::Result<std::process::Output> {
    command
        .arg(format!(
            "{MOUNT}={}",
            std::fs::read_link("/proc/self/ns/mnt")?.display()
        ))
        .args(auto_h3.then(|| format!("{AUTO_H3}=1")))
        .args(
            std::env::var("BLAZECORE_RESOLVED_ROOT")
                .ok()
                .map(|root| format!("BLAZECORE_RESOLVED_ROOT={root}")),
        )
        .arg(std::env::current_exe()?)
        .args(KERNEL_TEST_ARGS)
        .output()
}
fn check_child(
    output: &std::process::Output,
    disabled: &str,
    loopback_disabled: &str,
    missing: &str,
) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "managed kernel test failed (default.disable_ipv6={disabled}, lo.disable_ipv6={loopback_disabled}, missing ::1={missing}): {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
