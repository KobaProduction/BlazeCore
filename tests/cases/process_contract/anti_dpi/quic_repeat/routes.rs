use super::*;

pub(super) async fn per_transport() {
    let (tcp_origin, udp_origin) = bind_dual_transport_origin().await.unwrap();
    let origin_addr = tcp_origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = dual_config(address, origin_addr);
    let (_directory, _proxy) = start_direct(&config, reservation).await;
    check_protocols(address, &tcp_origin, &udp_origin).await;
}

async fn check_protocols(
    address: std::net::SocketAddr,
    tcp_origin: &tokio::net::TcpListener,
    udp_origin: &tokio::net::UdpSocket,
) {
    let request = b"GET / HTTP/1.1\r\nHost:\t local.test:8080 \t\r\n\r\n";
    let trimmed = b"GET / HTTP/1.1\r\nHost:local.test:8080\r\n\r\n";
    let initial = quinn_initial().await;
    for (name, expected, copies) in [
        (PROTECTED, trimmed.as_slice(), 2),
        (ORDINARY, request.as_slice(), 1),
    ] {
        check_tcp_exchange(address, tcp_origin, name, request, expected).await;
        check_udp_exchange(address, udp_origin, name, initial.as_slice(), copies).await;
    }
}

pub(super) async fn selected_peer() {
    let selected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let selected_addr = selected.local_addr().unwrap();
    let ordinary_addr = ordinary.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = selected_config(proxy, selected_addr, ordinary_addr);
    let (_directory, _proxy) = start_atomic(&config, [reservation]).await;

    timeout(
        Duration::from_secs(8),
        verify_isolation(proxy, &selected, &ordinary, selected_addr, ordinary_addr),
    )
    .await
    .expect("loopback UDP peer isolation exchange timed out");
}

pub(super) async fn one_protocol() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = protocol_config(address, origin_addr);
    let (_directory, _proxy) = start_atomic(&config, [reservation]).await;

    timeout(Duration::from_secs(12), check_selection(address, &origin))
        .await
        .expect("UDP Initial repeat exchanges did not finish");
}

async fn bind_dual_transport_origin() -> std::io::Result<(TcpListener, UdpSocket)> {
    let mut retries = 15;
    loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        match TcpListener::bind(udp.local_addr()?).await {
            Ok(tcp) => return Ok((tcp, udp)),
            Err(error)
                if retries > 0
                    && (error.kind() == ErrorKind::AddrInUse
                        || (cfg!(windows) && error.raw_os_error() == Some(10013))) =>
            {
                // A port assigned by the UDP stack can be reserved by the TCP stack.
                retries -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn dual_config(address: std::net::SocketAddr, origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "trim-host": {"strategy": "http_host_case", "trim_host_ows": true},
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {
            "client_group": "protected-direct",
            "anti_dpi": {"tcp": "trim-host", "udp": "repeat"},
            "client_chain": "direct",
        },
        {
            "address": address,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": dual_rules(origin_addr),
        },
    ])
}

fn selected_config(
    proxy: std::net::SocketAddr,
    selected_addr: std::net::SocketAddr,
    ordinary_addr: std::net::SocketAddr,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"destination_port": [selected_addr.port()]}, "anti_dpi": "repeat"},
                {"conditions": {"destination_port": [ordinary_addr.port()]}},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

fn protocol_config(address: std::net::SocketAddr, origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "udp_initial_repeat"},
        }}},
        {"client_group": "protected-direct", "client_chain": "direct", "anti_dpi": "repeat"},
        {
            "address": address, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "udp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "protected-direct", "override_address": origin_addr},
                {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct",
                 "override_address": origin_addr},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

fn dual_rules(origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {
            "conditions": {"domain": [PROTECTED]},
            "client_chain": "protected-direct",
            "override_address": origin_addr,
        },
        {
            "conditions": {"domain": [ORDINARY]},
            "client_chain": "direct",
            "override_address": origin_addr,
        },
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

async fn send_replies(
    selected: &tokio::net::UdpSocket,
    ordinary: &tokio::net::UdpSocket,
    request: &[u8],
) {
    let peer = receive_datagrams(selected, [request]).await;
    ordinary
        .send_to(b"ordinary fixture reply", peer)
        .await
        .unwrap();
    selected
        .send_to(b"selected fixture reply", peer)
        .await
        .unwrap();
}

async fn assert_empty(association: &Socks5UdpAssociation) {
    let mut buffer = [0; 128];
    assert!(
        timeout(
            Duration::from_millis(150),
            association.socket().recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "the profiled destination delivered an additional reply"
    );
}

async fn select_reply(
    selected: &tokio::net::UdpSocket,
    ordinary: &tokio::net::UdpSocket,
    association: &Socks5UdpAssociation,
    selected_addr: std::net::SocketAddr,
) {
    let request = b"selected request";
    let (reply, ()) = tokio::join!(
        association.send_to_with_timeout(
            SocksDestination::Ip(selected_addr),
            request,
            Duration::from_secs(3),
        ),
        send_replies(selected, ordinary, request)
    );
    assert_eq!(reply.unwrap(), b"selected fixture reply");
}

async fn repeat_discovery(
    address: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    protected: &SocksDestination,
    discovery: [u8; 74],
) -> Socks5UdpAssociation {
    let discord = opens(address).await;
    let (response, expected) = tokio::join!(
        discord.send_to_with_timeout(protected.clone(), &discovery, Duration::from_secs(3)),
        async {
            let bytes = discovery.as_slice();
            let peer = receive_datagrams(origin, [bytes, bytes]).await;
            let response = voice_ip_discovery_response(&discovery, peer);
            origin.send_to(&response, peer).await.unwrap();
            response
        }
    );
    assert_eq!(response.unwrap(), expected.as_slice());
    no_extra_copy(origin).await;
    discord
}

async fn check_unmatched(
    address: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    protected: SocksDestination,
    initial: Vec<u8>,
    discovery: [u8; 74],
) {
    let unmatched = opens(address).await;
    let peer = exchange_to(&unmatched, origin, protected.clone(), b"ordinary UDP", 1).await;
    no_extra_copy(origin).await;
    for bytes in [initial.as_slice(), discovery.as_slice()] {
        assert_eq!(
            exchange_to(&unmatched, origin, protected.clone(), bytes, 1).await,
            peer
        );
        no_extra_copy(origin).await;
    }
}

async fn check_selection(address: std::net::SocketAddr, origin: &tokio::net::UdpSocket) {
    let initial = quinn_initial().await;
    let discovery = voice_ip_discovery_request();
    let protected = SocksDestination::Hostname(PROTECTED.into(), 443);
    for (target, copies) in [
        (SocksDestination::Hostname(ORDINARY.into(), 443), 1),
        (protected.clone(), 2),
    ] {
        let association = opens(address).await;
        exchange_to(&association, origin, target, &initial, copies).await;
        no_extra_copy(origin).await;
    }
    let _discord = repeat_discovery(address, origin, &protected, discovery).await;
    check_unmatched(address, origin, protected, initial, discovery).await;
}

async fn verify_isolation(
    proxy: std::net::SocketAddr,
    selected: &tokio::net::UdpSocket,
    ordinary: &tokio::net::UdpSocket,
    selected_addr: std::net::SocketAddr,
    ordinary_addr: std::net::SocketAddr,
) {
    let association = opens(proxy).await;
    select_reply(selected, ordinary, &association, selected_addr).await;
    assert_empty(&association).await;

    exchange_to(
        &association,
        ordinary,
        SocksDestination::Ip(ordinary_addr),
        b"ordinary request",
        1,
    )
    .await;
}

async fn check_udp_exchange(
    address: std::net::SocketAddr,
    udp_origin: &UdpSocket,
    name: &str,
    initial: &[u8],
    copies: usize,
) {
    let association = timeout(Duration::from_secs(5), opens(address))
        .await
        .expect("SOCKS UDP association setup timed out");
    let target = SocksDestination::Hostname(name.into(), 443);
    let (reply, _) = tokio::join!(
        association.send_to_with_timeout(target, initial, Duration::from_secs(5)),
        response_after(udp_origin, std::iter::repeat_n(initial, copies)),
    );
    assert_eq!(reply.unwrap(), b"accepted", "UDP reply for {name}");
    no_extra_copy(udp_origin).await;
}
