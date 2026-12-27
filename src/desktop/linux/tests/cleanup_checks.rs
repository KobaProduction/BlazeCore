use super::*;
pub(super) async fn check_conflicting_policy_rule(
    resources: &Arc<crate::resources::ResourceScope>,
    family: &str,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    replace_owned_policy_rule(family)?;
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.is_some());
    drop(session);
    assert!(cleanup().await.is_err());
    assert!(Journal::lock()?.load()?.is_some());
    assert!(run("ip", &[family, "rule", "show"])?.contains("12001:"));
    delete_conflicting_policy_rule(family)?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

pub(super) async fn check_foreign_rule_and_prepare_rollback(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("ip", &["rule", "add", "priority", "12000", "table", "main"])?;
    assert!(Session::prepare(spec(false), resources).await.is_err());
    assert!(run("ip", &["rule", "show"])?.contains("12000:"));
    run("ip", &["rule", "del", "priority", "12000", "table", "main"])?;
    let mut session = Session::prepare(spec(false), resources).await?;
    assert!(Session::prepare(spec(false), resources).await.is_err());
    let executable = session.nft.clone();
    session.nft = "/bin/false".into();
    assert!(session.prepare_network().await.is_err());
    session.nft = executable;
    session.close().await?;
    drop(session);
    assert!(Journal::lock()?.load()?.is_none());
    Ok(())
}

pub(super) async fn check_firewall_cleanup_preserves_foreign_tables(
    resources: &Arc<crate::resources::ResourceScope>,
    shutdown: Shutdown,
    missing: bool,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let record = serde_json::to_value(session.journal.load()?.unwrap())?;
    let table = session.record.table();
    check_firewall_on_link_updates(&mut session, &table).await?;
    assert_eq!(
        serde_json::to_value(session.journal.load()?.unwrap())?,
        record
    );
    run("nft", &["add", "table", "ip", &table])?;
    change_managed_firewall_before_cleanup(&mut session, &table, missing).await?;
    if matches!(shutdown, Shutdown::Close) {
        session.close().await?;
    }
    drop(session);
    cleanup().await?;
    check_foreign_firewall_tables(&table)
}

fn check_foreign_firewall_tables(table: &str) -> io::Result<()> {
    assert!(Journal::lock()?.load()?.is_none());
    run("nft", &["list", "table", "inet", "foreign_preserved"])?;
    run("nft", &["list", "table", "ip", table])?;
    run("nft", &["delete", "table", "ip", table])?;
    assert_no_owned_firewall()
}

async fn check_firewall_on_link_updates(session: &mut Session, table: &str) -> io::Result<()> {
    let network = "192.0.3.0/24".parse().unwrap();
    run("ip", &["addr", "add", "192.0.3.1/24", "dev", "native0"])?;
    session.reconcile().await?;
    assert!(session.on_link.contains(&network));
    assert!(run("nft", &["list", "set", "inet", table, "onlink4"])?.contains("192.0.3.0/24"));
    run("ip", &["addr", "del", "192.0.3.1/24", "dev", "native0"])?;
    session.reconcile().await?;
    assert!(!session.on_link.contains(&network));
    assert!(!run("nft", &["list", "set", "inet", table, "onlink4"])?.contains("192.0.3.0/24"));
    Ok(())
}

async fn change_managed_firewall_before_cleanup(
    session: &mut Session,
    table: &str,
    missing: bool,
) -> io::Result<()> {
    if missing {
        run("nft", &["delete", "table", "inet", table])?;
        assert_eq!(
            session.reconcile().await.unwrap_err().to_string(),
            "managed nft table disappeared"
        );
    } else {
        run("nft", &["flush", "chain", "inet", table, "output"])?;
        run("nft", &["add", "rule", "inet", table, "output", "counter"])?;
        session.reconcile().await?;
    }
    Ok(())
}

pub(super) async fn route_ownership_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            check_managed_route_selector_conflict(&resources, spec(redirect), ipv6).await?;
        }
    }
    for ipv6 in [false, true] {
        for shutdown in [Shutdown::Close, Shutdown::Orphan] {
            check_managed_route_and_rule_conflicts(&resources, ipv6, shutdown).await?;
        }
    }
    Ok(())
}

async fn check_managed_route_selector_conflict(
    resources: &Arc<crate::resources::ResourceScope>,
    spec: Spec,
    ipv6: bool,
) -> io::Result<()> {
    let mut session = active_session(spec, resources).await?;
    let expected =
        routes::default_route(&session.record.spec, session.record.ifindex.unwrap(), ipv6);
    routes::request(session.handle.route().del(expected.clone()).execute()).await?;
    let mut changed = expected;
    change_selector(&mut changed, ipv6);
    routes::request(session.handle.route().add(changed).execute()).await?;
    assert!(session.reconcile().await.is_err());
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.is_some());
    drop(session);
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    Ok(())
}

async fn check_managed_route_and_rule_conflicts(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv6: bool,
    shutdown: Shutdown,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    replace_managed_default_route_with_native(&session, ipv6).await?;
    assert!(session.reconcile().await.is_err());
    let family = if ipv6 { "-6" } else { "-4" };
    replace_owned_policy_rule(family)?;
    let expected_errors = concat!(
        "managed TUN routing table was changed externally; refusing to forget it; ",
        "managed TUN policy rule is changed or conflicting; refusing to remove it",
    );
    if matches!(shutdown, Shutdown::Close) {
        check_conflicting_route_close(&mut session, expected_errors).await?;
    }
    drop(session);
    check_conflicting_route_cleanup(family, expected_errors).await
}

async fn replace_managed_default_route_with_native(
    session: &Session,
    ipv6: bool,
) -> io::Result<()> {
    let native = routes::link(&session.handle, "native0")
        .await?
        .unwrap()
        .header
        .index;
    routes::request(
        session
            .handle
            .route()
            .add(routes::default_route(&session.record.spec, native, ipv6))
            .replace()
            .execute(),
    )
    .await
}

fn replace_owned_policy_rule(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "12001",
            "fwmark",
            "0x20000000/0x60000000",
            "table",
            "12000",
        ],
    )?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "12000", "table", "12000"],
    )?;
    Ok(())
}

fn delete_conflicting_policy_rule(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[family, "rule", "del", "priority", "12001", "table", "12000"],
    )?;
    Ok(())
}

async fn check_conflicting_route_close(
    session: &mut Session,
    expected_errors: &str,
) -> io::Result<()> {
    let retained = session.ingress().unwrap();
    assert_eq!(
        session.close().await.unwrap_err().to_string(),
        expected_errors
    );
    assert!(routes::link(&session.handle, "blazecore0").await?.is_none());
    assert!(session.ingress.is_none());
    assert!(session.journal.load()?.is_some());
    drop(retained);
    Ok(())
}

async fn check_conflicting_route_cleanup(family: &str, expected_errors: &str) -> io::Result<()> {
    assert_eq!(cleanup().await.unwrap_err().to_string(), expected_errors);
    assert!(Journal::lock()?.load()?.is_some());
    assert!(run("ip", &[family, "rule", "show"])?.contains("12001:"));
    assert!(run("ip", &[family, "route", "show", "table", "12000"])?.contains("native0"));
    delete_conflicting_policy_rule(family)?;
    run("ip", &[family, "route", "del", "table", "12000", "default"])?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

pub(super) fn assert_no_owned_firewall() -> io::Result<()> {
    let listing: serde_json::Value = serde_json::from_str(&run("nft", &["-j", "list", "tables"])?)?;
    assert!(
        !listing["nftables"].as_array().unwrap().iter().any(|entry| {
            entry["table"]["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("blazecore_"))
        }),
        "owned firewall survived cleanup: {listing}"
    );
    Ok(())
}
#[derive(Clone, Copy)]
pub(super) enum Shutdown {
    Close,
    Orphan,
}
fn change_selector(changed: &mut rtnetlink::packet_route::route::RouteMessage, ipv6: bool) {
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};
    if ipv6 {
        changed.header.source_prefix_length = 64;
        changed
            .attributes
            .push(RouteAttribute::Source(RouteAddress::Inet6(
                "fd00:99::".parse().unwrap(),
            )));
    } else {
        changed.header.tos = 16;
    }
}
