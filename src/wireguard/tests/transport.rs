use super::*;
async fn inject_noise(port: u16) {
    let noise = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    for data in [&b""[..], &b"malformed WireGuard"[..], &[0xff; 148][..]] {
        noise.send_to(data, ("127.0.0.1", port)).await.unwrap();
    }
}
#[tokio::test]
async fn wireguard_tcp_udp_both_families_empty_outer_and_reload_rebind() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(20), reload_pair(&resources))
        .await
        .unwrap();
}
async fn reload_pair(resources: &Arc<ResourceScope>) {
    let (reservation, mut configs) = reserve_pair();
    let port = reservation.local_addr().unwrap().port();
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    drop(reservation);
    let connector = prepared.endpoints[CLIENT].connector.clone();
    assert!(connector.handle().is_err());
    let mut dns = DnsRegistry::new(resources);
    let mut running = Running::default();
    for _ in 0..2 {
        prepared.start(&mut dns, &mut running).await.unwrap();
        inject_noise(port).await;
        echo_both(connector.as_ref()).await;
        running.stop().await;
        assert!(connector.handle().is_err());
        let _rebind = UdpSocket::bind(("0.0.0.0", port)).await.unwrap();
    }
}

#[tokio::test]
async fn wireguard_mapped_ipv4_destinations_use_the_ipv4_tunnel() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reservation, mut configs) = reserve_pair();
        configs.wireguard_endpoints[CLIENT].addresses = vec!["10.77.0.2/32".into()];
        configs.wireguard_endpoints[CLIENT].peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        mapped_echo(prepared.endpoints[CLIENT].connector.as_ref()).await;
        running.stop().await;
    })
    .await
    .unwrap();
}
async fn mapped_echo(connector: &dyn SocketConnector) {
    let (tcp, udp, _echoes) = echo_servers(false).await;
    let mapped =
        |address: SocketAddr| SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), address.port());
    check_echo(connector, mapped(tcp), mapped(udp)).await;
}
async fn transfer(connector: Arc<Connector>, tcp: SocketAddr, id: u8) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let target = NetLocation::from_ip_addr(tcp.ip(), tcp.port()).into();
    let stream = connector.connect(&resolver, &target).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let payload = vec![id; 256 * 1024];
    let mut response = vec![0; payload.len()];
    let send = async {
        write.write_all(&payload).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let receive = async {
        read.read_exact(&mut response).await.unwrap();
    };
    tokio::join!(send, receive);
    assert_eq!(response, payload);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_concurrent_tcp_transfers_preserve_all_data() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(20), async {
        let (reservation, mut configs) = reserve_pair();
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        let (tcp, _, _echoes) = echo_servers(false).await;
        let mut flows = JoinSet::new();
        for id in 0..16u8 {
            let connector = prepared.endpoints[CLIENT].connector.clone();
            flows.spawn(transfer(connector, tcp, id));
        }
        while let Some(result) = flows.join_next().await {
            result.unwrap();
        }
        running.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_mapped_ipv4_outer_endpoint_uses_ipv4_transport() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        for listen in [
            None,
            Some("0.0.0.0:0"),
            Some("[::]:0"),
            Some("[::ffff:127.0.0.1]:0"),
        ] {
            check_outer(listen, &resources).await;
        }
    })
    .await
    .unwrap();
}

async fn check_outer(listen: Option<&str>, resources: &Arc<ResourceScope>) {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    let mut configs = validate(&pair_config(port)).unwrap();
    let client = &mut configs.wireguard_endpoints[CLIENT];
    client.listen = listen.map(|address| address.parse().unwrap());
    client.peers[0].endpoint = Some(format!("[::ffff:127.0.0.1]:{port}"));
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    assert_eq!(
        prepared.endpoints[CLIENT].peers[0].endpoints,
        vec![SocketAddr::from(([127, 0, 0, 1], port))]
    );
    drop(reservation);
    let mut running = start_prepared(&prepared, resources).await;
    let (tcp, udp, _echoes) = echo_servers(false).await;
    check_echo(prepared.endpoints[CLIENT].connector.as_ref(), tcp, udp).await;
    running.stop().await;
}
#[tokio::test]
async fn wireguard_ipv6_outer_transport() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let reservation = std::net::UdpSocket::bind("[::]:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        let mut configs = validate(&pair_config(port)).unwrap();
        configs.wireguard_endpoints[SERVER].listen = Some(format!("[::]:{port}").parse().unwrap());
        configs.wireguard_endpoints[CLIENT].peers[0].endpoint = Some(format!("[::1]:{port}"));
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        echo_both(prepared.endpoints[CLIENT].connector.as_ref()).await;
        running.stop().await;
        std::net::UdpSocket::bind(("::", port)).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_dual_stack_connect_falls_back_without_waiting_for_blackholed_ipv6() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reservation, mut configs) = reserve_pair();
        // Authenticated IPv6 packets are dropped by the remote peer's allowed_ips check.
        configs.wireguard_endpoints[SERVER].peers[0].allowed_ips = vec!["10.77.0.2/32".into()];
        let prepared = Prepared::new(&mut configs, &resources).await.unwrap();
        drop(reservation);
        let mut running = start_prepared(&prepared, &resources).await;
        let (tcp, _, _echoes) = echo_servers(false).await;
        check_fallback(&prepared, tcp).await;
        running.stop().await;
    })
    .await
    .unwrap();
}

async fn check_fallback(prepared: &Prepared, tcp: SocketAddr) {
    let resolver: Arc<dyn Resolver> = Arc::new(DualStackResolver(vec![
        SocketAddr::new("::1".parse().unwrap(), tcp.port()),
        tcp,
    ]));
    let target = NetLocation::from_str(&format!("dual.test:{}", tcp.port()), None)
        .unwrap()
        .into();
    let mut stream = prepared.endpoints[CLIENT]
        .connector
        .connect(&resolver, &target)
        .await
        .unwrap();
    stream.write_all(b"fallback").await.unwrap();
    let mut response = [0; 8];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"fallback");
    drop(stream);
}
#[tokio::test]
async fn wireguard_bind_selects_a_compatible_hostname_address() {
    let mut configs = validate(&pair_config(51820)).unwrap();
    let ipv4 = "127.0.0.1:51820".parse().unwrap();
    let ipv6 = "[::1]:51820".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(DualStackResolver(vec![ipv4, ipv6]));
    let client = &mut configs.wireguard_endpoints[CLIENT];
    let expected_allowed_ips = configure_hostname(client);
    for (listen, expected) in [("0.0.0.0:0", ipv4), ("[::1]:0", ipv6)] {
        client.listen = Some(listen.parse().unwrap());
        let peer = PreparedPeer::resolve(client, &client.peers[0], &resolver)
            .await
            .unwrap();
        assert_eq!(peer.endpoints, [expected], "listen: {listen}");
        assert_eq!(peer.config.allowed_ips, expected_allowed_ips);
        assert_eq!(
            peer.config.preshared_key.as_ref().map(|key| key.0),
            Some([47; 32])
        );
        assert_eq!(peer.config.keepalive, Some(25));
    }
}
fn configure_hostname(client: &mut WireguardDeviceConfig) -> [IpNetwork; 3] {
    let allowed_ips = ["2001:db8:1::/64", "192.0.2.128/25", "2001:db8:2::/63"];
    let expected_allowed_ips = allowed_ips.map(|prefix| prefix.parse::<IpNetwork>().unwrap());
    client.peers[0].endpoint = Some("dual-stack.test:51820".into());
    client.peers[0].allowed_ips = allowed_ips.map(str::to_owned).to_vec();
    client.peers[0].pre_shared_key = Some(crate::config::wireguard::WireguardKey([47; 32]));
    client.peers[0].persistent_keepalive = 25;
    expected_allowed_ips
}
