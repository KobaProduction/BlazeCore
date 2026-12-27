use super::*;

pub(super) async fn sniff_routes() {
    use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;

    let named = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/named")
        .await
        .unwrap();
    let fallback = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/fallback")
        .await
        .unwrap();
    let with_sniff = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let without_sniff = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sniff_addr = with_sniff.local_addr().unwrap();
    let plain_addr = without_sniff.local_addr().unwrap();
    let config = sniff_config(sniff_addr, plain_addr, &named, &fallback);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let _proxy = start_stand(&path, &config, (with_sniff, without_sniff)).await;
    check_sniff(sniff_addr, plain_addr).await;
}

pub(super) async fn datagram_routes() {
    use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;

    let quic = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/quic")
        .await
        .unwrap();
    let wireguard = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/wireguard")
        .await
        .unwrap();
    let ordinary = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/other")
        .await
        .unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = datagram_config(proxy_addr, &quic, &wireguard, &ordinary);
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let _proxy = start_stand(&config_path, &config, reservation).await;
    check_datagrams(proxy_addr).await;
}

fn wireguard_initial() -> Vec<u8> {
    #[cfg(all(any(unix, windows), feature = "wireguard"))]
    {
        wireguard_repeat::tunnel(41, 42)
            .format_handshake_initiation(false)
            .unwrap()
            .into_bytes()
            .as_ref()
            .to_vec()
    }
    #[cfg(not(all(any(unix, windows), feature = "wireguard")))]
    {
        let mut packet = vec![0; 148];
        packet[0] = 1;
        packet
    }
}

fn sniff_config(
    sniff_addr: std::net::SocketAddr,
    plain_addr: std::net::SocketAddr,
    named: &blazecore_test_support::test_servers::TestServer,
    fallback: &blazecore_test_support::test_servers::TestServer,
) -> Value {
    let rules = json!([
        {
            "conditions": {"all": [{"protocol": "quic"}, {"domain": ["quic.test"]}]},
            "override_address": named.local_addr(),
        },
        {
            "conditions": {"network": "udp"},
            "override_address": fallback.local_addr(),
        }
    ]);
    json!([
        {"address": sniff_addr, "protocol": {"type": "socks"}, "sniff": true, "rules": rules},
        {"address": plain_addr, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ])
}

fn datagram_config(
    proxy_addr: std::net::SocketAddr,
    quic: &blazecore_test_support::test_servers::TestServer,
    wireguard: &blazecore_test_support::test_servers::TestServer,
    ordinary: &blazecore_test_support::test_servers::TestServer,
) -> Value {
    json!([{
        "address": proxy_addr.to_string(),
        "protocol": {"type": "socks"},
        "rules": [
            {"conditions": {"protocol": "quic"}, "override_address": quic.local_addr().to_string()},
            {"conditions": {"protocol": "wireguard"}, "override_address": wireguard.local_addr().to_string()},
            {"conditions": {"network": "udp"}, "override_address": ordinary.local_addr().to_string()},
        ]
    }])
}

async fn check_sniff(sniff_addr: std::net::SocketAddr, plain_addr: std::net::SocketAddr) {
    use blazecore_test_support::socks5::SocksDestination;
    let packet = quinn_initial().await;
    let mut broken = packet.clone();
    *broken.last_mut().unwrap() ^= 1;
    let ip = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let explicit = SocksDestination::Hostname("requested.test".into(), 443);
    for (addr, target, bytes, suffix) in [
        (sniff_addr, ip.clone(), &packet, &b"/named"[..]),
        (plain_addr, ip.clone(), &packet, &b"/fallback"[..]),
        (sniff_addr, ip, &broken, &b"/fallback"[..]),
        (sniff_addr, explicit, &packet, &b"/fallback"[..]),
    ] {
        expect_suffix(addr, &target, bytes, suffix, Duration::from_secs(3)).await;
    }
}

async fn check_datagrams(proxy_addr: std::net::SocketAddr) {
    let initial = quinn_initial().await;
    let mut v2_header = initial.clone();
    // Header-only fixture for the v2 packet type. The payload is opaque to the classifier.
    v2_header[0] = (v2_header[0] & 0x0f) | 0xd0;
    v2_header[1..5].copy_from_slice(&0x6b33_43cf_u32.to_be_bytes());

    let wg = wireguard_initial();
    let mut changed_reserved = wg.clone();
    changed_reserved[1] = 1;
    tokio::time::timeout(
        Duration::from_secs(12),
        classify_datagrams(proxy_addr, initial, v2_header, wg, changed_reserved),
    )
    .await
    .expect("SOCKS classification test timed out");
}

async fn expect_suffix(
    proxy_addr: std::net::SocketAddr,
    target: &blazecore_test_support::socks5::SocksDestination,
    packet: &[u8],
    suffix: &[u8],
    wait: Duration,
) {
    use blazecore_test_support::socks5::Socks5UdpAssociation;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", proxy_addr.port())
        .await
        .unwrap();
    let reply = udp
        .send_to_with_timeout(target.clone(), packet, wait)
        .await
        .unwrap();
    assert_eq!(reply, [packet, suffix].concat());
}

async fn classify_datagrams(
    proxy_addr: std::net::SocketAddr,
    initial: Vec<u8>,
    v2_header: Vec<u8>,
    wg: Vec<u8>,
    changed_reserved: Vec<u8>,
) {
    use blazecore_test_support::socks5::SocksDestination;
    let truncated = &initial[..initial.len().min(1199)];
    let target = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    for (packet, suffix) in [
        (&initial[..], &b"/quic"[..]),
        (&v2_header[..], &b"/quic"[..]),
        (truncated, &b"/other"[..]),
        (&wg[..], &b"/wireguard"[..]),
        (&wg[..wg.len() - 1], &b"/other"[..]),
        (&changed_reserved[..], &b"/other"[..]),
        (&b"ordinary UDP"[..], &b"/other"[..]),
    ] {
        expect_suffix(proxy_addr, &target, packet, suffix, Duration::from_secs(2)).await;
    }
}
