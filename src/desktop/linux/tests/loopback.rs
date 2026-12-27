use super::*;
pub(super) fn host_ipv6_settings() -> io::Result<Vec<String>> {
    ["all", "default", "lo", "native0"]
        .map(|name| std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6")))
        .into_iter()
        .collect()
}

pub(super) async fn readonly_ipv6_configuration() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    const DEFAULT: &str = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
    let inherited = std::fs::read_to_string(DEFAULT)?;
    std::fs::write(DEFAULT, "0")?;
    let mut spec = spec(false);
    spec.addresses.retain(ipnetwork::IpNetwork::is_ipv6);
    spec.routes.retain(ipnetwork::IpNetwork::is_ipv6);
    let mut session = Session::prepare(spec, &resources).await?;
    mount_read_only(DEFAULT)?;
    let result = session.prepare_network().await;
    run("umount", &["/proc/sys"])?;
    std::fs::write(DEFAULT, inherited)?;
    result?;
    session.activate().await?;
    session.reconcile().await?;
    session.close().await?;
    Ok(())
}

pub(super) async fn owned_tun_ipv6_setting() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let inherited = std::fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6")?;
    for ipv6 in [false, true] {
        let mut spec = spec(false);
        if !ipv6 {
            spec.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
            spec.routes.retain(ipnetwork::IpNetwork::is_ipv4);
        }
        let mut session = Session::prepare(spec, &resources).await?;
        session.prepare_network().await?;
        assert_eq!(
            std::fs::read_to_string("/proc/sys/net/ipv6/conf/blazecore0/disable_ipv6")?.trim(),
            if ipv6 { "0" } else { inherited.trim() },
        );
        session.close().await?;
        assert!(!std::path::Path::new("/proc/sys/net/ipv6/conf/blazecore0").exists());
    }
    Ok(())
}

pub(super) async fn prepared_session(
    spec: Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    let mut session = Session::prepare(spec, resources).await?;
    session.prepare_network().await?;
    Ok(session)
}

pub(super) async fn active_session(
    spec: Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    let mut session = prepared_session(spec, resources).await?;
    session.activate().await?;
    Ok(session)
}

const LOOPBACK: &str = "/proc/sys/net/ipv6/conf/lo/disable_ipv6";
const NONLOCAL: &str = "/proc/sys/net/ipv6/ip_nonlocal_bind";
const NONLOCAL4: &str = "/proc/sys/net/ipv4/ip_nonlocal_bind";
pub(super) async fn redirect_loopback_changes() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let original = std::fs::read_to_string(LOOPBACK)?;
    let nonlocal = std::fs::read_to_string(NONLOCAL)?;
    let nonlocal4 = std::fs::read_to_string(NONLOCAL4)?;
    std::fs::write(NONLOCAL4, "1")?;
    for change in ["disable", "remove", "down", "remove4"] {
        for active in [false, true] {
            check_redirect_loopback_change(LOOPBACK, change, active, &resources).await?;
        }
    }
    verify_ipv6_loopback_fallback(LOOPBACK, NONLOCAL, &resources).await?;
    let _session = verify_missing_ipv6_loopback(&resources).await?;
    std::fs::write(NONLOCAL, nonlocal)?;
    assert_eq!(std::fs::read_to_string(NONLOCAL4)?.trim(), "1");
    std::fs::write(NONLOCAL4, nonlocal4)?;
    std::fs::write(LOOPBACK, original)?;
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_redirect_loopback_change(
    loopback: &str,
    change: &str,
    active: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    restore_ipv6_loopback(loopback)?;
    let mut session = prepared_session(spec(true), resources).await?;
    assert!(session.redirect_ports.iter().all(Option::is_some));
    if active {
        session.activate().await?;
    }
    apply_loopback_change(loopback, change).await?;
    assert_redirect_loopback_error(&mut session, change, active).await;
    session.close().await?;
    assert!(session.journal.load()?.is_none());
    assert_no_owned_firewall()?;
    if change == "remove4" {
        drop(session);
        verify_ipv4_loopback_fallback(resources).await?;
    }
    Ok(())
}

async fn assert_redirect_loopback_error(session: &mut Session, change: &str, active: bool) {
    let error = if active {
        session.reconcile().await.unwrap_err()
    } else {
        session.activate().await.unwrap_err()
    };
    assert!(
        error.to_string().contains("loopback is unavailable"),
        "{error}"
    );
    if change == "remove4" {
        assert!(error.to_string().starts_with("IPv4 loopback"), "{error}");
    }
}

async fn apply_loopback_change(loopback: &str, change: &str) -> io::Result<()> {
    match change {
        "disable" => std::fs::write(loopback, "1")?,
        "remove" => {
            run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
        }
        "down" => {
            run("ip", &["link", "set", "lo", "down"])?;
        }
        "remove4" => {
            run("ip", &["addr", "del", "127.0.0.1/8", "dev", "lo"])?;
            drop(tokio::net::TcpListener::bind("127.0.0.1:0").await?);
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn verify_ipv4_loopback_fallback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut fallback = prepared_session(spec(true), resources).await?;
    assert!(fallback.redirect_ports[0].is_none() && fallback.redirect_ports[1].is_some());
    fallback.activate().await?;
    fallback.reconcile().await?;
    let counters = redirect_counts(&fallback).await?;
    assert!(counters[0].is_none() && counters[1].is_some());
    fallback.close().await?;
    run("ip", &["addr", "add", "127.0.0.1/8", "dev", "lo"])?;
    Ok(())
}

async fn verify_ipv6_loopback_fallback(
    loopback: &str,
    nonlocal: &str,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("ip", &["link", "set", "lo", "up"])?;
    std::fs::write(loopback, "1")?;
    std::fs::write(nonlocal, "1")?;
    drop(tokio::net::TcpListener::bind("[::1]:0").await?);
    let mut session = prepared_session(spec(true), resources).await?;
    let ports = session.redirect_ports;
    assert!(ports[0].is_some() && ports[1].is_none());
    std::fs::write(loopback, "0")?;
    session.activate().await?;
    session.reconcile().await?;
    assert_eq!(
        session.redirect_ports, ports,
        "fallback remains fixed until restart"
    );
    session.close().await?;
    drop(session);
    std::fs::write(nonlocal, "0")?;
    Ok(())
}

async fn verify_missing_ipv6_loopback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Session> {
    run("ip", &["-6", "addr", "del", "::1/128", "dev", "lo"])?;
    let error = tokio::net::TcpListener::bind("[::1]:0").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    let mut session = prepared_session(spec(true), resources).await?;
    assert!(session.redirect_ports[0].is_some() && session.redirect_ports[1].is_none());
    session.activate().await?;
    session.reconcile().await?;
    session.close().await?;
    run(
        "ip",
        &["-6", "addr", "add", "::1/128", "dev", "lo", "nodad"],
    )?;
    Ok(session)
}

fn mount_read_only(path: &str) -> io::Result<()> {
    run("mount", &["--bind", "/proc/sys", "/proc/sys"])?;
    run("mount", &["-o", "remount,bind,ro", "/proc/sys"])?;
    assert_eq!(
        std::fs::write(path, "0").unwrap_err().raw_os_error(),
        Some(libc::EROFS),
    );
    Ok(())
}
fn restore_ipv6_loopback(loopback: &str) -> io::Result<()> {
    run("ip", &["link", "set", "lo", "up"])?;
    std::fs::write(loopback, "0")?;
    run(
        "ip",
        &["-6", "addr", "replace", "::1/128", "dev", "lo", "nodad"],
    )?;
    Ok(())
}
