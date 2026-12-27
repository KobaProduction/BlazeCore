use super::*;
pub(super) async fn ownership() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for ipv6 in [false, true] {
        let family = if ipv6 { "-6" } else { "-4" };
        reject_fallback_rule_during_prepare(&resources, family).await?;
        reject_foreign_fallback_rule(&resources, family).await?;
        for change in ["missing", "additional", "changed"] {
            reject_modified_fallback_rule(&resources, ipv6, family, change).await?;
        }
    }
    clean_up_partial_rules(&resources).await?;
    retain_guard_when_link_ownership_changes(&resources).await
}

async fn reject_fallback_rule_during_prepare(
    resources: &Arc<ResourceScope>,
    family: &str,
) -> io::Result<()> {
    run(
        "ip",
        &[family, "rule", "add", "priority", "32768", "table", "main"],
    )?;
    let error = Session::prepare(spec(false), resources)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("fallback priority 32768"));
    run(
        "ip",
        &[family, "rule", "del", "priority", "32768", "table", "main"],
    )?;
    Ok(())
}

async fn reject_foreign_fallback_rule(
    resources: &Arc<ResourceScope>,
    family: &str,
) -> io::Result<()> {
    let mut session = Session::prepare(spec(false), resources).await?;
    session.prepare_network().await?;
    session.activate().await?;
    run(
        "ip",
        &[family, "rule", "add", "priority", "32768", "table", "main"],
    )?;
    check_foreign_conflict(&mut session).await?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "32768", "table", "main"],
    )?;
    session.close().await?;
    drop(session);
    Ok(())
}

async fn reject_modified_fallback_rule(
    resources: &Arc<ResourceScope>,
    ipv6: bool,
    family: &str,
    change: &str,
) -> io::Result<()> {
    let mut session = Session::prepare(spec(false), resources).await?;
    session.prepare_network().await?;
    session.activate().await?;
    modify_fallback_rule(&session, ipv6, change).await?;
    assert!(session.reconcile().await.is_err());
    if change != "missing" {
        assert!(session.close().await.is_err());
        assert!(session.journal.load()?.is_some());
        assert!(run("ip", &[family, "rule", "show"])?.contains("32768:"));
        run("ip", &[family, "rule", "del", "priority", "32768"])?;
    }
    session.close().await?;
    Ok(())
}

async fn modify_fallback_rule(session: &Session, ipv6: bool, change: &str) -> io::Result<()> {
    use rtnetlink::packet_route::rule::RuleAttribute;

    let expected = routes::fallback_rule(&session.record.spec, ipv6);
    let actual = routes::rules(&session.handle, ipv6)
        .await?
        .into_iter()
        .find(|rule| routes::same_rule(rule, &expected))
        .unwrap();
    if change != "additional" {
        routes::request(session.handle.rule().del(actual).execute()).await?;
    }
    if change != "missing" {
        let mut rule = expected;
        rule.attributes.push(RuleAttribute::FwMark(7));
        let mut add = session.handle.rule().add();
        *add.message_mut() = rule;
        routes::request(add.execute()).await?;
    }
    Ok(())
}

async fn clean_up_partial_rules(resources: &Arc<ResourceScope>) -> io::Result<()> {
    // Older v1 journals and partial setup can have only the early rules.
    let mut session = Session::prepare(spec(false), resources).await?;
    session.prepare_network().await?;
    for family in ["-4", "-6"] {
        run("ip", &[family, "rule", "del", "priority", "32768"])?;
    }
    drop(session);
    cleanup().await?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()
}

async fn retain_guard_when_link_ownership_changes(
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let mut session = Session::prepare(spec(false), resources).await?;
    session.prepare_network().await?;
    let retained = session.ingress().unwrap();
    run(
        "ip",
        &["link", "set", "blazecore0", "alias", "externally-changed"],
    )?;
    let error = session.close().await.unwrap_err();
    assert!(error.to_string().contains("retaining its egress guard"));
    quiescent_capture_rejected(&session).await?;
    restore_alias(&session)?;
    session.close().await?;
    drop(retained);
    assert_no_owned_firewall()
}

async fn check_foreign_conflict(session: &mut Session) -> io::Result<()> {
    let error = session.reconcile().await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "managed TUN policy rules are missing, changed, or conflicting"
    );
    let error = session.close().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("managed TUN policy rule is changed or conflicting; refusing to remove it"),
        "{error}"
    );
    assert!(session.journal.load()?.is_some());
    Ok(())
}
fn restore_alias(session: &Session) -> io::Result<()> {
    run(
        "ip",
        &[
            "link",
            "set",
            "blazecore0",
            "alias",
            &session.record.alias(),
        ],
    )?;
    Ok(())
}
