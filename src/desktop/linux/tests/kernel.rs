use super::*;
pub(super) async fn kernel_capture() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    install_strict_rpf()?;
    let (port, tcp_echo, udp_echo) = start_kernel_echo().await?;
    fallback::proxy_delivery().await?;
    for redirect in [false, true] {
        check_kernel_capture_mode(redirect, port, &resources).await?;
    }
    check_managed_delivery_matrix(port).await?;
    orphan_helper_recovery().await?;
    preflight_failures().await?;
    ownership_failures().await?;
    route_ownership_failures().await?;
    interception_validation().await?;
    if std::env::var_os("BLAZECORE_RESOLVED_ROOT").is_some() {
        check_resolved_matrix().await?;
    }
    drop((tcp_echo, udp_echo));
    Ok(())
}

fn install_strict_rpf() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "strict_rpf"])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "strict_rpf",
            "prerouting",
            "{ type filter hook prerouting priority -150; }",
        ],
    )?;
    run("nft", DROP_MISSING)?;
    Ok(())
}

async fn start_kernel_echo() -> io::Result<(u16, AbortOnDropHandle<()>, AbortOnDropHandle<()>)> {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let tcp_echo = AbortOnDropHandle::new(tokio::spawn(echo_tcp(tcp)));
    let udp_echo = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut packet = [0; 4096];
        loop {
            let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
            udp.send_to(&packet[..length], peer).await.unwrap();
        }
    }));
    Ok((port, tcp_echo, udp_echo))
}

async fn check_kernel_capture_mode(
    redirect: bool,
    port: u16,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let mut native_dns = native_dns_connections().await?;
    if !redirect {
        install_native_tracker()?;
    }
    native_dns.extend(native_dns_connections().await?);
    let unreplied = native_unreplied_udp().await?;
    let (config, spec) = capture_configuration(redirect, port)?;
    let mut session = prepared_session(spec, resources).await?;
    let mut capture = start_kernel_capture(&mut session, &config, redirect, resources).await?;
    check_existing_capture_flows(&session, redirect, &unreplied, &mut native_dns).await?;
    check_loopback_redirect_ports(&session).await?;
    check_captured_echo_flows(port).await?;
    restart_limited_capture(&mut session, &config, &mut capture, resources, port).await?;
    close_kernel_capture(&mut session, &mut capture.tasks).await?;
    drop(capture);
    drop(session);
    assert_kernel_capture_removed().await
}

fn install_native_tracker() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "native_tracker"])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "native_tracker",
            "output",
            "{ type filter hook output priority -200; }",
        ],
    )?;
    run("nft", TRACK_ESTABLISHED)?;
    Ok(())
}

const DROP_MISSING: &[&str] = &[
    "add",
    "rule",
    "inet",
    "strict_rpf",
    "prerouting",
    "meta",
    "nfproto",
    "ipv6",
    "fib",
    "saddr",
    ".",
    "mark",
    ".",
    "iif",
    "oif",
    "missing",
    "counter",
    "drop",
];
async fn echo_tcp(tcp: tokio::net::TcpListener) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (mut stream, _) = tcp.accept().await.unwrap();
        connections.spawn(async move {
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
    }
}
const TRACK_ESTABLISHED: &[&str] = &[
    "add",
    "rule",
    "inet",
    "native_tracker",
    "output",
    "ct",
    "state",
    "established",
    "counter",
];
