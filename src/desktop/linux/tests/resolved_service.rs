use super::*;
pub(super) async fn resolved_fixture() -> io::Result<Vec<tokio::process::Child>> {
    let Some(root) = std::env::var_os("BLAZECORE_RESOLVED_ROOT") else {
        return Ok(Vec::new());
    };
    let root = std::path::PathBuf::from(root);
    resolver_user()?;
    resolver_environment()?;
    let bus = start_bus().await?;
    let resolver = tokio::process::Command::new(root.join("lib/systemd/systemd-resolved"))
        .kill_on_drop(true)
        .spawn()?;
    wait_for_resolver().await?;
    Ok(vec![resolver, bus])
}

async fn wait_for_resolver() -> io::Result<()> {
    let journal = Journal::lock()?;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if resolved::Resolved::preflight(journal.lease()).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    Ok(())
}

fn resolved_bus_policy(denied: Option<&str>) -> io::Result<()> {
    let deny = denied
        .map(|method| format!("<deny send_interface=\"org.freedesktop.resolve1.Manager\" send_member=\"{method}\"/>"))
        .unwrap_or_default();
    std::fs::write(
        "/run/managed-bus.conf",
        format!(
            "<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/><allow send_destination=\"*\"/><allow receive_sender=\"*\"/>{deny}</policy></busconfig>"
        ),
    )
}

fn reload_resolved_bus_policy(denied: Option<&str>) -> io::Result<()> {
    resolved_bus_policy(denied)?;
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReloadConfig",
        ],
    )?;
    Ok(())
}

pub(super) async fn resolved_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for (denied, orphan) in [
        ("SetLinkDomains", false),
        ("RevertLink", false),
        ("RevertLink", true),
    ] {
        check_resolved_failure(denied, orphan, &resources).await?;
    }
    reload_resolved_bus_policy(None)
}

async fn check_resolved_failure(
    denied: &str,
    orphan: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    reload_resolved_bus_policy(Some(denied))?;
    let mut spec = spec(true);
    spec.auto_dns = true;
    let mut session = Session::prepare(spec, resources).await?;
    assert!(session.resolved.is_some());
    session.prepare_network().await?;
    session.activate().await?;
    assert!(session.active);
    assert!(session.record.dns_pending);
    check_pending_dns(&session, denied)?;
    session.reconcile().await?;
    let retained = session.ingress().unwrap();
    close_resolved_failure(session, orphan).await?;
    drop(retained);
    Ok(())
}

fn check_pending_dns(session: &Session, denied: &str) -> io::Result<()> {
    let index = session.record.ifindex.unwrap();
    let settings = resolved_link_settings(index)?;
    assert!(!settings["DNS"]["data"].as_array().unwrap().is_empty());
    if denied == "SetLinkDomains" {
        assert_eq!(settings["Domains"]["data"], json!([]));
    }
    Ok(())
}

async fn close_resolved_failure(mut session: Session, orphan: bool) -> io::Result<()> {
    if orphan {
        drop(session);
        cleanup().await?;
    } else {
        session.close().await?;
        assert!(routes::link(&session.handle, "blazecore0").await?.is_none());
        assert!(session.journal.load()?.is_none());
        drop(session);
    }
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    assert_resolved_link_gone()
}
fn assert_resolved_link_gone() -> io::Result<()> {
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

pub(super) fn resolved_link_settings(index: u32) -> io::Result<serde_json::Value> {
    let link = resolver_link(index)?;
    let settings = run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.resolve1",
            link["data"][0].as_str().unwrap(),
            "org.freedesktop.DBus.Properties",
            "GetAll",
            "s",
            "org.freedesktop.resolve1.Link",
        ],
    )?;
    let mut settings: serde_json::Value = serde_json::from_str(&settings)?;
    Ok(settings["data"][0].take())
}

pub(super) async fn resolved_service_loss() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut spec = spec(true);
    spec.auto_dns = true;
    let mut session = Session::prepare(spec.clone(), &resources).await?;
    assert!(session.resolved.is_some());
    session.prepare_network().await?;
    session.activate().await?;
    stop_resolved_service(&session).await?;
    session.reconcile().await?;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    drop(session);
    restart_without_resolved(spec, &resources).await
}
async fn restart_without_resolved(
    spec: Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut session = Session::prepare(spec, resources).await?;
    assert!(session.resolved.is_none());
    session.prepare_network().await?;
    session.activate().await?;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    Ok(())
}

async fn stop_resolved_service(session: &Session) -> io::Result<()> {
    let pid = resolver_pid()?;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        while resolved_link_settings(session.record.ifindex.unwrap()).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

pub(super) async fn resolved_foreign_namespace() -> io::Result<()> {
    configure_foreign_defaults()?;
    disable_llmnr()?;
    let before = resolved_link_settings(3)?;
    assert_eq!(before["DNS"]["data"], json!([]));
    assert_eq!(before["Domains"]["data"], json!([]));
    let output = tokio::process::Command::new("ip")
        .args(["netns", "exec", "peer"])
        .arg(std::env::current_exe()?)
        .args(KERNEL_TEST_ARGS)
        .env("BLAZECORE_RESOLVED_FOREIGN", "1")
        .kill_on_drop(true)
        .output()
        .await?;
    blazecore_test_support::isolated::assert_one_test_passed(&output);
    assert_eq!(resolved_link_settings(3)?, before);
    Ok(())
}

fn resolver_user() -> io::Result<()> {
    for name in ["passwd", "group"] {
        let original = format!("/etc/{name}");
        let mut contents = std::fs::read_to_string(&original)?;
        if !contents
            .lines()
            .any(|line| line.starts_with("systemd-resolve:"))
        {
            contents.push_str(if name == "passwd" {
                "systemd-resolve:x:60000:60000:Resolver:/:/usr/sbin/nologin\n"
            } else {
                "systemd-resolve:x:60000:\n"
            });
        }
        let copy = format!("/run/{name}");
        std::fs::write(&copy, contents)?;
        run("mount", &["--bind", &copy, &original])?;
    }
    Ok(())
}
fn resolver_environment() -> io::Result<()> {
    std::fs::create_dir_all("/run/dbus")?;
    std::fs::create_dir_all("/run/systemd/resolved.conf.d")?;
    std::fs::create_dir_all("/run/systemd/resolve")?;
    run(
        "chown",
        &["systemd-resolve:systemd-resolve", "/run/systemd/resolve"],
    )?;
    std::fs::write(
        "/run/systemd/resolved.conf.d/zz-test.conf",
        "[Resolve]\nDNS=\nFallbackDNS=\nDNSOverTLS=yes\nDNSSEC=yes\nLLMNR=yes\nMulticastDNS=yes\n",
    )?;
    resolved_bus_policy(None)?;
    Ok(())
}
async fn start_bus() -> io::Result<tokio::process::Child> {
    let bus = tokio::process::Command::new("dbus-daemon")
        .args(["--config-file=/run/managed-bus.conf", "--nofork"])
        .kill_on_drop(true)
        .spawn()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        while tokio::net::UnixStream::connect("/run/dbus/system_bus_socket")
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    Ok(bus)
}
fn resolver_link(index: u32) -> io::Result<serde_json::Value> {
    let link = run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "GetLink",
            "i",
            &index.to_string(),
        ],
    )?;
    let link: serde_json::Value = serde_json::from_str(&link)?;
    Ok(link)
}
fn resolver_pid() -> io::Result<i32> {
    let credentials: serde_json::Value = serde_json::from_str(&run(
        "busctl",
        &[
            "--system",
            "--json=short",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixProcessID",
            "s",
            "org.freedesktop.resolve1",
        ],
    )?)?;
    let pid = credentials["data"][0].as_u64().unwrap() as i32;
    assert!(pid > 1);
    Ok(pid)
}
fn configure_foreign_defaults() -> io::Result<()> {
    let native: serde_json::Value =
        serde_json::from_str(&run("ip", &["-j", "link", "show", "native0"])?)?;
    assert_eq!(native[0]["ifindex"], 3);
    for (family, gateway) in [("-4", "192.0.2.1"), ("-6", "fd00:1::1")] {
        run(
            "ip",
            &[
                "-n", "peer", family, "route", "add", "default", "via", gateway,
            ],
        )?;
    }
    Ok(())
}
fn disable_llmnr() -> io::Result<()> {
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "SetLinkLLMNR",
            "is",
            "3",
            "no",
        ],
    )?;
    Ok(())
}
