use super::*;
pub(super) async fn preflight_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    check_native_route_selectors(&resources).await?;
    let mut ipv4_only = spec(false);
    ipv4_only.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
    ipv4_only.routes.retain(ipnetwork::IpNetwork::is_ipv4);
    for family in ["-4", "-6"] {
        for inverted in [false, true] {
            for mark in ["0/0x40000000", "0x40000000/0x40000000"] {
                check_foreign_mark_reservation(family, inverted, mark, &ipv4_only, &resources)
                    .await?;
            }
        }
        check_mark_conflict_on_reconcile(family, &ipv4_only, &resources).await?;
    }
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

async fn check_native_route_selectors(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    for (family, gateway, selector) in [
        ("-4", "192.0.2.2", ["tos", "0x10"]),
        ("-6", "fd00:1::2", ["from", "fd00:99::/64"]),
    ] {
        run("ip", &[family, "route", "del", "default"])?;
        let mut route = vec![family, "route", "add", "default"];
        route.extend(selector);
        route.extend(["via", gateway, "dev", "native0"]);
        run("ip", &route)?;
        drop(Session::prepare(spec(false), resources).await?);
        route[2] = "del";
        run("ip", &route)?;
        run("ip", &[family, "route", "add", "default", "via", gateway])?;
        drop(Session::prepare(spec(false), resources).await?);
    }
    Ok(())
}

async fn check_foreign_mark_reservation(
    family: &str,
    inverted: bool,
    mark: &str,
    ipv4_only: &Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut rule = vec![family, "rule", "add", "priority", "13000"];
    if inverted {
        rule.push("not");
    }
    rule.extend(["fwmark", mark, "table", "13000"]);
    run("ip", &rule)?;
    for spec in [spec(false), ipv4_only.clone()] {
        let error = Session::prepare(spec, resources)
            .await
            .err()
            .unwrap_or_else(|| panic!("accepted {rule:?}"));
        assert!(error.to_string().contains("mark reservation"), "{error}");
    }
    rule[2] = "del";
    run("ip", &rule)?;
    Ok(())
}

async fn check_mark_conflict_on_reconcile(
    family: &str,
    ipv4_only: &Spec,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut session = active_session(ipv4_only.clone(), resources).await?;
    add_foreign_mark(family)?;
    let error = session.reconcile().await.unwrap_err();
    assert!(error.to_string().contains("mark reservation"), "{error}");
    session.close().await?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "13000", "table", "13000"],
    )?;
    Ok(())
}

pub(super) async fn ownership_failures() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    check_ipv4_ownership_with_foreign_ipv6(&resources).await?;
    check_firewall_disappears_during_activation(&resources).await?;
    for applied in [false, true] {
        check_failed_firewall_update(&resources, applied).await?;
    }
    for failure in ["exit 1", "printf invalid", "printf '{}'"] {
        check_unreadable_firewall_listing(&resources, failure).await?;
    }
    for family in ["-4", "-6"] {
        check_conflicting_policy_rule(&resources, family).await?;
    }
    check_foreign_table_preserved(&resources).await
}
async fn check_foreign_table_preserved(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run("nft", &["add", "table", "inet", "foreign_preserved"])?;
    check_foreign_rule_and_prepare_rollback(resources).await?;
    for shutdown in [Shutdown::Close, Shutdown::Orphan] {
        for missing in [false, true] {
            check_firewall_cleanup_preserves_foreign_tables(resources, shutdown, missing).await?;
        }
    }
    Ok(())
}

async fn check_ipv4_ownership_with_foreign_ipv6(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    add_foreign_nexthop()?;
    let mut config = configuration(true);
    config.addresses.retain(ipnetwork::IpNetwork::is_ipv4);
    config.route_address = vec!["0.0.0.0/0".parse().unwrap()];
    let ipv4_only = Spec::from_configs(&[crate::config::Config::TunServer(config)])?.unwrap();
    check_ipv4_session_preserves_foreign_ipv6_rules(resources, &ipv4_only).await?;
    check_ipv4_rejects_foreign_ipv6_mark(resources, ipv4_only).await?;
    run("ip", &["-6", "route", "del", "fd00:3::/64"])?;
    run("ip", &["nexthop", "del", "id", "42"])?;
    Ok(())
}

async fn check_ipv4_session_preserves_foreign_ipv6_rules(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv4_only: &Spec,
) -> io::Result<()> {
    add_foreign_ipv6_rules()?;
    let mut session = active_session(ipv4_only.clone(), resources).await?;
    session.reconcile().await?;
    session.close().await?;
    drop(session);
    assert!(run("ip", &["-6", "rule", "show"])?.contains("100:"));
    assert!(run("ip", &["-6", "route", "show", "table", "12000"])?.contains("default"));
    assert!(Session::prepare(spec(true), resources).await.is_err());
    run(
        "ip",
        &["-6", "rule", "del", "priority", "100", "table", "12000"],
    )?;
    run("ip", &["-6", "route", "del", "table", "12000", "default"])?;
    assert!(Session::prepare(spec(true), resources).await.is_err());
    Ok(())
}

async fn check_ipv4_rejects_foreign_ipv6_mark(
    resources: &Arc<crate::resources::ResourceScope>,
    ipv4_only: Spec,
) -> io::Result<()> {
    add_foreign_ipv6_mark()?;
    assert!(Session::prepare(ipv4_only, resources).await.is_err());
    run(
        "ip",
        &["-6", "rule", "del", "priority", "13000", "table", "main"],
    )?;
    Ok(())
}

fn add_foreign_ipv6_mark() -> io::Result<()> {
    run(
        "ip",
        &[
            "-6",
            "rule",
            "add",
            "priority",
            "13000",
            "fwmark",
            "0x40000000/0x60000000",
            "table",
            "main",
        ],
    )?;
    Ok(())
}

async fn check_firewall_disappears_during_activation(
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut session = prepared_session(spec(false), resources).await?;
    let executable = session.nft.clone();
    let table = session.record.table();
    let helper = "/run/nft-delete-after-install";
    write_nft_test_helper(
        helper,
        format!(
            "#!/bin/sh\n{executable} \"$@\" || exit $?\nif [ \"$*\" = '-j -f -' ]; then\n{executable} delete table inet {table}\nfi\n"
        ),
    )?;
    session.nft = helper.into();
    assert_eq!(
        session.activate().await.unwrap_err().to_string(),
        "managed nft table disappeared"
    );
    assert!(session.journal.load()?.unwrap().firewall_pending);
    session.nft = executable;
    session.close().await
}

async fn check_failed_firewall_update(
    resources: &Arc<crate::resources::ResourceScope>,
    applied: bool,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let record = serde_json::to_value(session.journal.load()?.unwrap())?;
    fail_update(&mut session, applied)?;
    run("ip", &["addr", "add", "192.0.3.1/24", "dev", "native0"])?;
    assert!(session.reconcile().await.is_err());
    assert_eq!(
        serde_json::to_value(session.journal.load()?.unwrap())?,
        record
    );
    assert!(!session.on_link.contains(&"192.0.3.0/24".parse().unwrap()));
    check_update(&session, applied)?;
    drop(session);
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    run("ip", &["addr", "del", "192.0.3.1/24", "dev", "native0"])?;
    Ok(())
}

async fn check_unreadable_firewall_listing(
    resources: &Arc<crate::resources::ResourceScope>,
    failure: &str,
) -> io::Result<()> {
    let mut session = active_session(spec(false), resources).await?;
    let executable = session.nft.clone();
    let helper = "/run/nft-unreadable-tables";
    write_nft_test_helper(helper, format!("#!/bin/sh\n{failure}\n"))?;
    session.nft = helper.into();
    assert!(session.reconcile().await.is_err());
    assert!(session.close().await.is_err());
    assert!(session.journal.load()?.unwrap().firewall_pending);
    run("nft", &["list", "table", "inet", &session.record.table()])?;
    session.nft = executable;
    session.close().await?;
    drop(session);
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

fn write_nft_test_helper(path: &str, contents: String) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn add_foreign_mark(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "13000",
            "fwmark",
            "0/0x40000000",
            "table",
            "13000",
        ],
    )?;
    Ok(())
}
fn add_foreign_nexthop() -> io::Result<()> {
    run(
        "ip",
        &[
            "-6",
            "nexthop",
            "add",
            "id",
            "42",
            "via",
            "fd00:1::2",
            "dev",
            "native0",
        ],
    )?;
    run("ip", &["-6", "route", "add", "fd00:3::/64", "nhid", "42"])?;
    Ok(())
}
fn add_foreign_ipv6_rules() -> io::Result<()> {
    run(
        "ip",
        &["-6", "rule", "add", "priority", "100", "table", "12000"],
    )?;
    run(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "table",
            "12000",
            "default",
            "via",
            "fd00:1::2",
            "dev",
            "native0",
        ],
    )?;
    Ok(())
}
fn fail_update(session: &mut Session, applied: bool) -> io::Result<()> {
    let executable = session.nft.clone();
    let helper = "/run/nft-fail-update";
    let apply = if applied { "\"$@\"" } else { "--check \"$@\"" };
    write_nft_test_helper(
        helper,
        format!(
            "#!/bin/sh\nif [ \"$*\" = '-j -f -' ]; then\n{executable} {apply} || exit $?\nexit 1\nfi\nexec {executable} \"$@\"\n"
        ),
    )?;
    session.nft = helper.into();
    Ok(())
}
fn check_update(session: &Session, applied: bool) -> io::Result<()> {
    assert_eq!(
        run(
            "nft",
            &["list", "set", "inet", &session.record.table(), "onlink4"]
        )?
        .contains("192.0.3.0/24"),
        applied
    );
    Ok(())
}
