use super::*;

async fn start_detour(kernel: &KernelPeer, peer_host: &str) -> io::Result<Detour> {
    let mut ports = PortHelper::new();
    let (_, socks_port) = ports.get_localhost_listener_port();
    let (_, outer_port) = ports.get_localhost_listener_port();
    let (client_config, outer_config) =
        detoured_client_configs(kernel, socks_port, outer_port, peer_host)?;
    let outer = start_blazecore_server(&outer_config)?;
    let client = start_blazecore_server(&client_config)?;
    ports.wait_for_all_ports().await?;
    Ok(Detour {
        _client: client,
        outer,
        outer_config,
        socks_port,
        _ports: ports,
    })
}

fn detoured_client_configs(
    kernel: &KernelPeer,
    socks_port: u16,
    outer_port: u16,
    peer_host: &str,
) -> io::Result<(String, String)> {
    let protocol = vless_protocol();
    let outer_config = serde_json::to_string(&json!([{
        "address": format!("0.0.0.0:{outer_port}"), "protocol": protocol,
        "rules": [{"masks": format!("{peer_host}/32"), "action": "allow", "override_address": "127.0.0.1:0"}],
    }])).unwrap();
    let kernel_port = kernel.port()?;
    let mut client = config::client(kernel_port);
    client["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    client["client_chains"][0]["address"] = json!(format!("{peer_host}:{kernel_port}"));
    client["client_chains"][0]["protocol"]["persistent_keepalive"] = json!(1);
    client["client_chains"][0]["protocol"]["peer_client_chain"] =
        json!([{"address": format!("127.0.0.1:{outer_port}"), "protocol": protocol}]);
    let client_config = serde_json::to_string(&json!([client, config::socks(socks_port)])).unwrap();
    Ok((client_config, outer_config))
}

pub(super) async fn run_recovery_case() -> io::Result<()> {
    let echo = EchoTargets::new(false).await?;
    let kernel = kernel_peer()?; // A reachable peer makes forbidden direct fallback observable during the outage.
    let detour = start_detour(&kernel, "127.0.0.1").await?;
    let socks_port = detour.socks_port;
    let (stream, udp_target, udp) = before_outage(&echo, socks_port).await?;
    drop(detour.outer);
    check_kernel_carrier_outage(&udp, udp_target).await;
    let _outer = start_blazecore_server(&detour.outer_config)?;
    let before = kernel.counters()?;
    // TCP retransmission and a fresh outer association recover the existing inner flow.
    timeout(Duration::from_secs(20), bulk_echo(stream)).await??;
    kernel.assert_transfer(before, TCP_BYTES)?;
    assert_eq!(
        udp.send_to(udp_target, b"after recovery").await?,
        b"after recovery"
    );
    Ok(())
}

async fn check_kernel_carrier_outage(udp: &Socks5UdpAssociation, udp_target: SocketAddr) {
    for _ in 0..8 {
        assert!(
            timeout(
                Duration::from_millis(750),
                udp.send_to(udp_target, b"no direct fallback")
            )
            .await
            .is_err()
        );
    }
}

pub(super) async fn run_rekey_case() -> io::Result<()> {
    let echo = EchoTargets::new(false).await?;
    let kernel = kernel_peer()?;
    let detour = start_detour(&kernel, "192.0.2.200").await?;
    let socks_port = detour.socks_port;
    let target = SocketAddr::new("10.77.0.1".parse().unwrap(), echo.tcp().port());
    let stream = connect(socks_port, target).await?;
    check_key_rotation(&kernel, stream, &echo, socks_port, target).await
}

pub(super) async fn run_psk_rejection_case() -> io::Result<()> {
    let echo = EchoTargets::new(false).await?;
    let protected = UdpSocket::bind("0.0.0.0:0").await?;
    let kernel = kernel_peer()?;
    kernel.set_preshared_key(42, 99)?;
    let detour = start_detour(&kernel, "192.0.2.200").await?;
    let socks_port = detour.socks_port;
    let target = SocketAddr::new("10.77.0.1".parse().unwrap(), protected.local_addr()?.port());
    verify_rejected(&kernel, &protected, socks_port, target).await?;
    kernel.set_preshared_key(42, 43)?;
    kernel.wait_for_handshake().await?;
    let before = kernel.counters()?;
    echo.check(socks_port, Some(target.ip())).await?;
    kernel.assert_transfer(before, ECHO_TCP_BYTES)?;
    Ok(())
}

async fn before_outage(
    echo: &EchoTargets,
    socks_port: u16,
) -> io::Result<(TcpStream, SocketAddr, Socks5UdpAssociation)> {
    let tcp_target = SocketAddr::new("10.77.0.1".parse().unwrap(), echo.tcp().port());
    let mut stream = connect(socks_port, tcp_target).await?;
    stream.write_all(b"before outage").await?;
    let mut bytes = [0; 13];
    stream.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"before outage");

    let udp_target = SocketAddr::new("10.77.0.1".parse().unwrap(), echo.udp().port());
    let udp = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
    assert_eq!(
        udp.send_to(udp_target, b"before outage").await?,
        b"before outage"
    );
    Ok((stream, udp_target, udp))
}

async fn verify_rejected(
    kernel: &KernelPeer,
    protected: &UdpSocket,
    socks_port: u16,
    target: SocketAddr,
) -> io::Result<()> {
    let udp = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
    assert!(
        timeout(Duration::from_secs(6), udp.send_to(target, b"wrong psk"))
            .await
            .is_err()
    );
    assert_eq!(kernel.handshake()?, 0);
    assert_eq!(
        protected.try_recv_from(&mut [0; 64]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "unauthenticated traffic reached the target"
    );
    drop(udp);
    Ok(())
}

async fn check_rekey_echo(
    stream: &mut TcpStream,
    udp: &Socks5UdpAssociation,
    udp_target: SocketAddr,
    sequence: u64,
) -> io::Result<()> {
    let payload = sequence.to_be_bytes();
    stream.write_all(&payload).await?;
    let mut response = [0; 8];
    stream.read_exact(&mut response).await?;
    assert_eq!(response, payload);
    assert_eq!(udp.send_to(udp_target, &payload).await?, payload);
    Ok(())
}
async fn wait_rekey(
    kernel: &KernelPeer,
    first_handshake: u64,
    stream: &mut TcpStream,
    udp: &Socks5UdpAssociation,
    udp_target: SocketAddr,
) -> io::Result<()> {
    let started = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut sequence = 0u64;
    loop {
        tick.tick().await;
        check_rekey_echo(stream, udp, udp_target, sequence).await?;
        if kernel.handshake()? > first_handshake {
            assert!(
                started.elapsed() >= Duration::from_secs(100),
                "unexpected handshake replacement before normal rekey"
            );
            return io::Result::Ok(());
        }
        sequence += 1;
    }
}

async fn check_key_rotation(
    kernel: &KernelPeer,
    mut stream: TcpStream,
    echo: &EchoTargets,
    socks_port: u16,
    target: SocketAddr,
) -> io::Result<()> {
    kernel.wait_for_handshake().await?;
    let first_handshake = kernel.handshake()?;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
    let udp_target = SocketAddr::new(target.ip(), echo.udp().port());
    assert_eq!(
        udp.send_to(udp_target, b"before rekey").await?,
        b"before rekey"
    );

    timeout(
        Duration::from_secs(150),
        wait_rekey(kernel, first_handshake, &mut stream, &udp, udp_target),
    )
    .await??;
    after_rekey(kernel, stream, udp, udp_target).await
}

fn kernel_peer() -> io::Result<KernelPeer> {
    KernelPeer::start(
        false,
        KernelLink {
            mtu: 1280,
            psk: true,
        },
        0,
    )
}

async fn after_rekey(
    kernel: &KernelPeer,
    stream: TcpStream,
    udp: Socks5UdpAssociation,
    udp_target: SocketAddr,
) -> io::Result<()> {
    let before = kernel.counters()?;
    timeout(Duration::from_secs(20), bulk_echo(stream)).await??;
    kernel.assert_transfer(before, TCP_BYTES)?;
    assert_eq!(
        udp.send_to(udp_target, b"after rekey").await?,
        b"after rekey"
    );
    Ok(())
}
