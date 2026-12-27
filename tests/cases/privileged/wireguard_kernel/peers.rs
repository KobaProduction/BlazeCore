use super::*;

async fn inbound_exchange(
    kernel: &KernelPeer,
    target: IpAddr,
    echo: &EchoTargets,
    marker: u8,
) -> io::Result<()> {
    let before = kernel.counters()?;
    let stream = TcpStream::connect(SocketAddr::new(target, echo.tcp().port())).await?;
    bulk_echo(stream).await?;
    let bind = match target {
        IpAddr::V6(_) => "[::]:0",
        IpAddr::V4(_) => "0.0.0.0:0",
    };
    let socket = UdpSocket::bind(bind).await?;
    let target = SocketAddr::new(target, echo.udp().port());
    let payload = vec![marker; 1200];
    for _ in 0..8 {
        socket.send_to(&payload, target).await?;
        let mut response = vec![0; payload.len() + 1];
        let (len, source) = socket.recv_from(&mut response).await?;
        assert_eq!(source, target);
        assert_eq!(&response[..len], payload);
    }
    kernel.assert_transfer(before, TCP_BYTES + 8 * payload.len())
}

pub(super) async fn run_multi_peer_case() -> io::Result<()> {
    let first = KernelPeer::configured(1280, true, kernel_config(true, None))?;
    let second = second_peer()?;
    assert!(run("ip", &["route", "get", "192.0.2.200"]).is_err());
    let (_process, _ports) = start_multi(&first, &second).await?;
    tokio::try_join!(first.wait_for_handshake(), second.wait_for_handshake())?;
    multi_exchange(&first, &second).await?;
    run("ip", &["link", "set", "wg1", "down"])?;
    let echo = EchoTargets::new(false).await?;
    timeout(
        Duration::from_secs(20),
        inbound_exchange(&first, "10.88.0.1".parse().unwrap(), &echo, 45),
    )
    .await??;
    Ok(())
}

async fn check_kernel_peer_source_isolation(
    peer: &KernelPeer,
    target_ip: IpAddr,
    ipv6: bool,
) -> io::Result<()> {
    // Distinct keys must not allow one peer to impersonate another peer's inner source.
    let protected = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let source = if ipv6 { "[fd77::3]:0" } else { "10.77.0.3:0" };
    let forged = UdpSocket::bind(source).await?;
    let target = SocketAddr::new(target_ip, protected.local_addr()?.port());
    let before = peer.counters()?;
    forged.send_to(b"wrong peer source", target).await?;
    let mut response = [0; 64];
    assert!(
        timeout(
            Duration::from_millis(750),
            protected.recv_from(&mut response)
        )
        .await
        .is_err(),
        "forwarded an authenticated packet with another peer's source address"
    );
    assert!(peer.counters()?[1] > before[1]);
    check_allowed(ipv6, target, &protected, response).await
}

async fn check_allowed(
    ipv6: bool,
    target: SocketAddr,
    protected: &UdpSocket,
    mut response: [u8; 64],
) -> io::Result<()> {
    let source = if ipv6 { "[fd77::2]:0" } else { "10.77.0.2:0" };
    let allowed = UdpSocket::bind(source).await?;
    allowed.send_to(b"allowed source", target).await?;
    let (len, _) = timeout(Duration::from_secs(5), protected.recv_from(&mut response)).await??;
    assert_eq!(&response[..len], b"allowed source");
    Ok(())
}

fn second_peer() -> io::Result<KernelPeer> {
    KernelPeer::configured(
        1280,
        true,
        KernelConfig {
            name: "wg1",
            local_key_seed: 44,
            peer_key_seed: 41,
            addresses: ["10.77.0.3/32", "fd77::3/128"],
            routes: ["10.88.0.2/32", "fd88::2/128"],
            endpoint: None,
        },
    )
}

fn multi_endpoint(
    first: &KernelPeer,
    second: &KernelPeer,
    outer_port: u16,
    protocol: &Value,
) -> io::Result<Value> {
    let mut endpoint = config::server(0);
    endpoint.as_object_mut().unwrap().remove("address");
    endpoint["protocol"]["mtu"] = json!(1280);
    endpoint["protocol"]["peer_client_chain"] =
        json!([{"address": format!("127.0.0.1:{outer_port}"), "protocol": protocol}]);
    endpoint["protocol"]["peers"] = json!([
        {"public_key": config::public(42), "pre_shared_key": config::key(43),
         "allowed_ips": ["10.77.0.2/32", "fd77::2/128"], "persistent_keepalive": 1,
         "endpoint": format!("192.0.2.200:{}", first.port()?)},
        {"public_key": config::public(44), "pre_shared_key": config::key(43),
         "allowed_ips": ["10.77.0.3/32", "fd77::3/128"], "persistent_keepalive": 1,
         "endpoint": format!("192.0.2.200:{}", second.port()?)},
    ]);
    endpoint["rules"][0]["masks"] = json!(["fd88::1/128", "fd88::2/128"]);
    Ok(endpoint)
}

async fn start_multi(first: &KernelPeer, second: &KernelPeer) -> io::Result<(Process, PortHelper)> {
    let mut ports = PortHelper::new();
    let (_, outer_port) = ports.get_localhost_listener_port();
    let protocol = vless_protocol();
    let endpoint = multi_endpoint(first, second, outer_port, &protocol)?;
    let outer = json!({
        "address": format!("0.0.0.0:{outer_port}"), "protocol": protocol,
        "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}],
    });
    let process =
        start_blazecore_server(&serde_json::to_string(&json!([endpoint, outer])).unwrap())?;
    ports.wait_for_all_ports().await?;
    Ok((process, ports))
}

async fn multi_exchange(first: &KernelPeer, second: &KernelPeer) -> io::Result<()> {
    for ipv6 in [false, true] {
        let echo = EchoTargets::new(ipv6).await?;
        let first_target = if ipv6 { "fd88::1" } else { "10.88.0.1" }.parse().unwrap();
        let second_target = if ipv6 { "fd88::2" } else { "10.88.0.2" }.parse().unwrap();
        timeout(Duration::from_secs(20), async {
            tokio::try_join!(
                inbound_exchange(first, first_target, &echo, 42),
                inbound_exchange(second, second_target, &echo, 44),
            )?;
            io::Result::Ok(())
        })
        .await??;

        check_kernel_peer_source_isolation(first, first_target, ipv6).await?;
    }
    Ok(())
}
