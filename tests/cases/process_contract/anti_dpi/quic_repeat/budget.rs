use super::*;

pub(super) async fn compare() {
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [first, second] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(first, second);
    let first = first.as_slice();
    let second = second.as_slice();
    let payload_limit = first.len();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = budget_config(proxy, controller, origin_addr, payload_limit);
    let (_directory, _proxy) = start_atomic(&config, [reservation, controller_reservation]).await;
    check_plans(controller, payload_limit).await;
    compare_hosts(proxy, &origin, first, second).await;
}

async fn check_plans(controller: std::net::SocketAddr, payload_limit: usize) {
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&rules_snapshot(controller).await),
        [
            Some(json!({"udp": "quic_initial_repeat"})),
            Some(json!({"udp": "quic_initial_repeat"})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"}})),
            Some(json!({"udp": "udp_initial_repeat", "max_repeat_payload_bytes": payload_limit})),
            Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"},
                        "max_repeat_payload_bytes": payload_limit})),
            None,
        ]
    );
}

async fn compare_hosts(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    first: &[u8],
    second: &[u8],
) {
    timeout(Duration::from_secs(12), async {
        let default = [first, first, second, second];
        let tightened = [first, first, second];
        for (host, expected) in [
            ("default.test", default.as_slice()),
            ("fixed.test", tightened.as_slice()),
            ("mapped.test", tightened.as_slice()),
            ("fixed-payload.test", tightened.as_slice()),
            ("mapped-payload.test", tightened.as_slice()),
        ] {
            exchange_flight(proxy, origin, host, expected, (first, second)).await;
        }
    })
    .await
    .expect("QUIC Initial budget comparison timed out");
}

fn budget_config(
    proxy: std::net::SocketAddr,
    controller: std::net::SocketAddr,
    origin_addr: std::net::SocketAddr,
    payload_limit: usize,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "default-repeat": {"strategy": "quic_initial_repeat"},
            "one-initial": {"strategy": "quic_initial_repeat", "max_initial_datagrams": 1},
            "fixed-payload": {"strategy": "udp_initial_repeat", "repeat_copies": 2,
                              "max_repeat_payload_bytes": payload_limit},
            "quic-payload": {"strategy": "quic_initial_repeat", "repeat_copies": 2,
                             "max_repeat_payload_bytes": payload_limit},
        }}},
        {"client_group": "mapped-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "one-initial"}}},
        {"client_group": "mapped-payload-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "quic-payload"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": budget_rules(origin_addr),
        },
    ])
}

fn budget_rules(origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {"conditions": {"domain": ["default.test"]}, "anti_dpi": "default-repeat",
         "override_address": origin_addr},
        {"conditions": {"domain": ["fixed.test"]}, "anti_dpi": "one-initial",
         "override_address": origin_addr},
        {"conditions": {"domain": ["mapped.test"]}, "client_chain": "mapped-direct",
         "override_address": origin_addr},
        {"conditions": {"domain": ["fixed-payload.test"]}, "anti_dpi": "fixed-payload",
         "override_address": origin_addr},
        {"conditions": {"domain": ["mapped-payload.test"]}, "client_chain": "mapped-payload-direct",
         "override_address": origin_addr},
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

async fn exchange_flight(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    host: &str,
    expected: &[&[u8]],
    (first, second): (&[u8], &[u8]),
) {
    let association = opens(proxy).await;
    let target = SocksDestination::Hostname(host.into(), 443);
    let datagram = encode_udp_datagram(&target, first).unwrap();
    association
        .socket()
        .send_to(&datagram, association.relay_addr())
        .await
        .unwrap();
    // The origin stays silent until it receives both fragments.
    let (response, _) = tokio::join!(
        association.send_to_with_timeout(target, second, Duration::from_secs(3)),
        response_after(origin, expected.iter().copied())
    );
    assert_eq!(response.unwrap(), b"accepted", "UDP reply for {host}");
    no_extra_copy(origin).await;
}
