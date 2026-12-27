use super::*;
fn init_logging() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = crate::logging::init_multi_logger(
            vec![Box::new(crate::logging::StderrWriter)],
            crate::logging::resolve_directives(),
        );
    }
}
type RelayTasks = Vec<tokio_util::task::AbortOnDropHandle<()>>;
async fn start_udp_carrier(server: Value, client: Value) -> (Value, RelayTasks) {
    init_logging();
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserved.local_addr().unwrap().to_string();
    let config = json!([{
        "address": address, "protocol": server,
        "rules": [{"masks": "127.0.0.1/32", "action": "allow"}],
    }]);
    let tasks = launch_server(config, reserved).await;
    (json!([{"address": address, "protocol": client}]), tasks)
}
async fn launch_server(config: Value, reserved: std::net::TcpListener) -> RelayTasks {
    let validated =
        crate::config::create_server_configs(serde_json::from_value(config).unwrap()).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    drop(reserved);
    crate::tcp::tcp_server::start_servers(
        validated.configs.into_iter().next().unwrap(),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .await
    .unwrap()
    .into_iter()
    .map(tokio_util::task::AbortOnDropHandle::new)
    .collect()
}
async fn check_bidirectional_udp_carrier(carrier: Value) {
    for provider in [GotaTun, AwgTun] {
        let mut fixture = Fixture::start(GotaTun, Some(provider), Some(carrier.clone())).await;
        let ipv4_packet = ipv4("10.10.0.7", "198.51.100.9", 253, 0, &[4; 16]);
        establish_through_carrier(&mut fixture, &ipv4_packet).await;
        fixture.network.monitor_started();
        fixture.network.advance();
        establish_through_carrier(&mut fixture, &ipv4_packet).await;
        let ipv6_packet = ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 16]);
        fixture
            .deliver(A, UPSTREAM, &ipv6_packet, "IPv6 over a proxy carrier")
            .await;
        let reply = ipv4("198.51.100.9", "10.10.0.7", 253, 0, &[7; 16]);
        fixture
            .deliver(UPSTREAM, A, &reply, "IPv4 return over a proxy carrier")
            .await;
        fixture.stop().await;
    }
}

async fn establish_through_carrier(fixture: &mut Fixture, packet: &[u8]) {
    // A proxy can take longer to connect than the initial WireGuard handshake.
    // Retry an application datagram while the tunnel establishes.
    let expected = after_one_router(packet);
    tokio::time::timeout(Duration::from_secs(18), async {
        loop {
            fixture.peers[A].send(packet).await;
            if let Some(received) = fixture.peers[UPSTREAM]
                .receive(Duration::from_secs(1))
                .await
            {
                assert_eq!(received, expected);
                break;
            }
        }
        while let Some(duplicate) = fixture.peers[UPSTREAM].receive(QUIET).await {
            assert_eq!(duplicate, expected);
        }
    })
    .await
    .expect("encrypted tunnel did not establish through the proxy carrier");
}

#[tokio::test]
async fn raw_wireguard_uses_vless_xhttp_udp_carrier() {
    let protocol = json!({
        "type": "xhttp", "path": "/raw-carrier", "http_version": "h2", "mode": "stream-one",
        "protocol": {
            "type": "vless", "user_id": "00000000-0000-4000-8000-000000000001",
            "udp_enabled": true,
        },
    });
    let (carrier, _relay) = start_udp_carrier(protocol.clone(), protocol).await;
    check_bidirectional_udp_carrier(carrier).await;
}

#[tokio::test]
async fn raw_wireguard_uses_both_socks_udp_carriers() {
    for mode in ["associate", "uot_v2"] {
        let server = json!({
            "type": "socks", "username": "wg-test", "password": "test-password", "udp_enabled": true,
        });
        let client = json!({
            "type": "socks", "username": "wg-test", "password": "test-password", "udp_mode": mode,
        });
        let (carrier, _relay) = start_udp_carrier(server, client).await;
        check_bidirectional_udp_carrier(carrier).await;
    }
}

#[tokio::test]
async fn raw_wireguard_udp_carrier_transports_full_ip_packets() {
    for provider in [GotaTun, AwgTun] {
        let carrier = json!([{"protocol": {"type": "direct"}}]);
        let mut fixture = Fixture::start(GotaTun, Some(provider), Some(carrier)).await;
        for packet in [
            ipv4("10.10.0.7", "198.51.100.9", 253, 0, &[4; 16]),
            ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 16]),
        ] {
            fixture
                .deliver(A, UPSTREAM, &packet, "raw IP over a UDP carrier")
                .await;
        }
        fixture.stop().await;
    }
}
