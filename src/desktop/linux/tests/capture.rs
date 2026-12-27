use super::*;
pub(super) fn capture_configuration(
    redirect: bool,
    port: u16,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    config["dns_hijack"] = json!(true);
    config["rules"] = json!([
        {"masks":["10.233.0.0/30", "fd73::/126"], "action":"allow"},
        {"masks":["0.0.0.0/0", "::/0"], "action":"allow", "override_address":format!("127.0.0.1:{port}")}
    ]);
    validated_configuration(serde_json::from_value(config)?)
}

pub(super) async fn start_kernel_capture(
    session: &mut Session,
    config: &crate::config::ResolvedTunConfig,
    redirect: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<Capture> {
    check_ports(session, redirect)?;
    let ingress = session.ingress().unwrap();
    let resolver = Arc::new(crate::resolver::NativeResolver::new());
    if !redirect {
        assert_no_redirects(&ingress, resolver.clone(), resources)?;
    }
    let clients = ingress::TestClients::new(resolver.clone(), resources);
    let admission = Ingress::tcp_admission(config);
    let mut tasks = Vec::new();
    ingress
        .start(config, clients, admission, &mut tasks)
        .await?;
    activate(session).await?;
    Ok(Capture {
        ingress,
        resolver: Some(resolver),
        tasks,
    })
}

pub(super) async fn check_existing_capture_flows(
    session: &Session,
    redirect: bool,
    unreplied: &[(tokio::net::UdpSocket, tokio::net::UdpSocket)],
    native_dns: &mut [(tokio::net::TcpStream, tokio::net::TcpStream)],
) -> io::Result<()> {
    dns_ready(&session.record).await?;
    invalid_tcp_rejected()?;
    native_services(session)
        .await
        .map_err(|error| io::Error::other(format!("native services: {error}")))?;
    check_unreplied(unreplied).await?;
    device_bound_connections(session).await.map_err(|error| {
        io::Error::other(format!("device-bound TCP (redirect={redirect}): {error}"))
    })?;
    for (client, server) in native_dns {
        exchange_native_dns(client, server)
            .await
            .map_err(|error| io::Error::other(format!("established DNS: {error}")))?;
    }
    tun_subnet_rejected(session).await?;
    Ok(())
}

pub(super) async fn check_loopback_redirect_ports(session: &Session) -> io::Result<()> {
    for (ipv6, port) in session.redirect_ports.iter().enumerate() {
        if let Some(port) = port {
            let address = std::net::SocketAddr::new(
                if ipv6 == 0 { "127.0.0.1" } else { "::1" }.parse().unwrap(),
                *port,
            );
            assert!(!matches!(
                tokio::time::timeout(
                    Duration::from_millis(100),
                    tokio::net::TcpStream::connect(address)
                )
                .await,
                Ok(Ok(_))
            ));
        }
    }
    Ok(())
}

pub(super) async fn check_captured_echo_flows(port: u16) -> io::Result<()> {
    for (source, destination) in [("192.0.2.1", "198.51.100.2"), ("fd00:1::1", "fd00:2::2")] {
        let source: std::net::IpAddr = source.parse().unwrap();
        let target = std::net::SocketAddr::new(destination.parse().unwrap(), port);
        for bound in [false, true] {
            check_captured_echo(source, target, bound).await?;
        }
    }
    Ok(())
}

async fn check_captured_echo(
    source: std::net::IpAddr,
    target: std::net::SocketAddr,
    bound: bool,
) -> io::Result<()> {
    let bind = std::net::SocketAddr::new(
        if bound {
            source
        } else if source.is_ipv4() {
            "0.0.0.0".parse().unwrap()
        } else {
            "::".parse().unwrap()
        },
        0,
    );
    let _udp = check_captured_udp_echo(bind, target).await?;
    check_captured_tcp_echo(bind, target, bound).await
}

async fn check_captured_udp_echo(
    bind: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> io::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.send_to(b"captured-udp", target).await?;
    let mut bytes = [0; 128];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut bytes)).await??;
    assert_eq!(peer, target);
    assert_eq!(&bytes[..length], b"captured-udp");
    Ok(socket)
}

async fn check_captured_tcp_echo(
    bind: std::net::SocketAddr,
    target: std::net::SocketAddr,
    bound: bool,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = if bind.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    if bound {
        socket.bind(bind)?;
    }
    let mut stream = tokio::time::timeout(Duration::from_secs(3), socket.connect(target)).await??;
    stream.write_all(b"captured-tcp").await?;
    let mut answer = [0; 12];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"captured-tcp");
    Ok(())
}

pub(super) async fn restart_limited_capture(
    session: &mut Session,
    config: &crate::config::ResolvedTunConfig,
    capture: &mut Capture,
    resources: &Arc<crate::resources::ResourceScope>,
    port: u16,
) -> io::Result<()> {
    session.reconcile().await?;
    let index = session.record.ifindex;
    check_reload(session, config)?;
    stop_fixture_tasks(&mut capture.tasks).await;
    assert_eq!(session.record.ifindex, index);
    let mut limited = config.clone();
    limited.resource_limits.max_tcp_connections = Some(1);
    let admission = Ingress::tcp_admission(&limited);
    let clients = ingress::TestClients::new(capture.resolver.take().unwrap(), resources);
    capture
        .ingress
        .start(&limited, clients, admission.clone(), &mut capture.tasks)
        .await?;
    if session.record.spec.redirect {
        redirect_dual_stack_limit(port, session, admission.as_ref().unwrap()).await?;
    }
    session.reconcile().await?;
    Ok(())
}

pub(super) async fn close_kernel_capture(
    session: &mut Session,
    tasks: &mut Vec<TunTask>,
) -> io::Result<()> {
    session.deactivate().await?;
    stop_fixture_tasks(tasks).await;
    session.close().await?;
    assert_no_owned_firewall()
}

pub(super) async fn assert_kernel_capture_removed() -> io::Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    assert!(routes::link(&handle, "blazecore0").await?.is_none());
    for ipv6 in [false, true] {
        assert!(!routes::rules(&handle, ipv6).await?.iter().any(|rule| {
            rule.attributes
                .contains(&rtnetlink::packet_route::rule::RuleAttribute::Priority(
                    12000,
                ))
        }));
    }
    Ok(())
}

pub(super) async fn check_managed_delivery_matrix(port: u16) -> io::Result<()> {
    for redirect in [false, true] {
        for ipv6 in [false, true] {
            managed_dns_egress(DnsMode { redirect, ipv6 })
                .await
                .map_err(|error| {
                    io::Error::other(format!(
                        "managed DNS (redirect={redirect}, ipv6={ipv6}): {error}"
                    ))
                })?;
        }
        process_recovery(port, redirect).await.map_err(|error| {
            io::Error::other(format!(
                "managed process recovery (redirect={redirect}): {error}"
            ))
        })?;
    }
    Ok(())
}

pub(super) async fn check_resolved_matrix() -> io::Result<()> {
    for redirect in [false, true] {
        for limit in [1, 2] {
            resolved_integration(limit, redirect).await?;
        }
    }
    resolved_foreign_namespace().await?;
    resolved_failures().await?;
    resolved_service_loss().await?;
    Ok(())
}

fn check_ports(session: &Session, redirect: bool) -> io::Result<()> {
    assert_eq!(session.redirect_ports[0].is_some(), redirect);
    assert_eq!(
        session.redirect_ports[1].is_some(),
        redirect
            && std::env::var("BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING").unwrap() != "1"
            && std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6")?.trim() == "0",
    );
    Ok(())
}
fn assert_no_redirects(
    ingress: &Ingress,
    resolver: Arc<dyn crate::resolver::Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let uncompiled = uncompiled_redirect_configuration();
    assert!(
        ingress
            .start_redirects(&uncompiled, resolver, None, resources)?
            .is_empty()
    );
    Ok(())
}
pub(super) async fn activate(session: &mut Session) -> io::Result<()> {
    quiescent_capture_rejected(session).await?;
    if let Err(error) = session.activate().await {
        eprintln!("rules: {}", run("ip", &["-j", "rule", "show"])?);
        eprintln!("firewall: {}", run("nft", &["-j", "list", "ruleset"])?);
        return Err(error);
    }
    Ok(())
}
pub(super) struct Capture {
    ingress: Arc<Ingress>,
    resolver: Option<Arc<dyn crate::resolver::Resolver>>,
    pub(super) tasks: Vec<TunTask>,
}
async fn check_unreplied(
    unreplied: &[(tokio::net::UdpSocket, tokio::net::UdpSocket)],
) -> io::Result<()> {
    for (client, peer) in unreplied {
        client.send(b"still-native").await?;
        let mut bytes = [0; 128];
        let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut bytes)).await??;
        assert_eq!(&bytes[..length], b"still-native");
    }
    Ok(())
}
fn check_reload(session: &Session, config: &crate::config::ResolvedTunConfig) -> io::Result<()> {
    session.validate(&[crate::config::ResolvedConfig::TunServer(config.clone())])?;
    let mut changed = config.clone();
    changed.mtu += 1;
    assert!(
        session
            .validate(&[crate::config::ResolvedConfig::TunServer(changed)])
            .is_err()
    );
    Ok(())
}
