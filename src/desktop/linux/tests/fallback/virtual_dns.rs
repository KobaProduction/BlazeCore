use super::*;
pub(super) async fn virtual_dns() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for redirect in [false, true] {
        for routes in [
            vec!["198.51.100.0/24"],
            vec!["198.51.100.0/24", "fd00:2::/64"],
            vec!["0.0.0.0/0", "::/0"],
        ] {
            exercise_virtual_dns(&resources, redirect, routes).await?;
        }
    }
    Ok(())
}

async fn exercise_virtual_dns(
    resources: &Arc<ResourceScope>,
    redirect: bool,
    routes: Vec<&str>,
) -> io::Result<()> {
    let (config, spec) = dns_config(redirect, routes)?;
    let selected_v6 = spec.routes.iter().any(ipnetwork::IpNetwork::is_ipv6);
    reserve_unselected(selected_v6)?;
    let mut session = prepared_session(spec, resources).await?;
    let tasks = start_fallback(session.ingress().unwrap().as_ref(), &config, resources).await?;
    session.activate().await?;
    assert_virtual_dns_routes(&session, selected_v6).await?;
    assert_virtual_dns_bypass(&session).await?;
    session.reconcile().await?;
    session.deactivate().await?;
    quiescent_capture_rejected(&session).await?;
    stop_ingress_tasks(tasks).await;
    session.close().await?;
    if !selected_v6 {
        restore_unselected_ipv6()?;
    }
    Ok(())
}

fn restore_unselected_ipv6() -> io::Result<()> {
    assert!(run("ip", &["-6", "rule", "show"])?.contains("32768:"));
    run(
        "ip",
        &["-6", "rule", "del", "priority", "32768", "table", "main"],
    )?;
    run("ip", &["-6", "route", "add", "default", "via", "fd00:1::2"])?;
    Ok(())
}

async fn assert_virtual_dns_routes(session: &Session, selected_v6: bool) -> io::Result<()> {
    assert_eq!(
        routes::rules(&session.handle, true)
            .await?
            .iter()
            .any(|rule| routes::same_rule(
                rule,
                &routes::fallback_rule(&session.record.spec, true)
            )),
        selected_v6
    );
    if !selected_v6 {
        check_unreachable().await?;
    }
    Ok(())
}

async fn assert_virtual_dns_bypass(session: &Session) -> io::Result<()> {
    dns_ready(&session.record).await?;
    for address in session.record.spec.dns_addresses()? {
        let socket = UdpSocket::bind(if address.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        assert!(socket.send_to(b"not-dns", (address, 54)).await.is_err());
        socket2::SockRef::from(&socket).set_mark(session.record.spec.linux.bypass_mark)?;
        assert!(socket.send_to(b"protected", (address, 53)).await.is_err());
    }
    Ok(())
}

fn dns_config(
    redirect: bool,
    routes: Vec<&str>,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = configuration(redirect);
    config.auto_dns = Some(true);
    config.dns_hijack = Some(true);
    config.route_address = routes
        .into_iter()
        .map(|route| route.parse().unwrap())
        .collect();
    config.route_exclude_address = vec!["10.0.0.0/8".parse().unwrap(), "fc00::/7".parse().unwrap()];
    validated_configuration(config)
}
fn reserve_unselected(selected_v6: bool) -> io::Result<()> {
    if !selected_v6 {
        run(
            "ip",
            &["-6", "rule", "add", "priority", "32768", "table", "main"],
        )?;
    }
    Ok(())
}
async fn check_unreachable() -> io::Result<()> {
    run("ip", &["-6", "route", "del", "default"])?;
    let socket = UdpSocket::bind("[::]:0").await?;
    assert_eq!(
        socket
            .send_to(b"not-selected", "[fd00:3::2]:9")
            .await
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENETUNREACH)
    );
    Ok(())
}
