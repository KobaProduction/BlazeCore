use super::*;

pub(super) async fn recover() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let config = config(address, origin.local_addr().unwrap());
    let (_directory, _proxy) = start_direct(&config, reservation).await;

    let packet = quinn_initial().await;
    let association = opens(address).await;
    exchange(&association, &origin, &packet, 2).await;
    exchange(&association, &origin, &packet, 1).await;
    no_extra_copy(&origin).await;

    assert_fragmented_client_hello_repeats_once(address, &origin, &packet).await;
    invalid_initials(address, &origin, packet).await;
}

async fn invalid_initials(
    address: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    packet: Vec<u8>,
) {
    let mut damaged = packet.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let mut trailing = packet.clone();
    trailing.extend_from_slice(b"trailing bytes");
    for bytes in [damaged.as_slice(), trailing.as_slice(), b"ordinary UDP"] {
        let association = opens(address).await;
        exchange(&association, origin, bytes, 1).await;
        no_extra_copy(origin).await;
    }
}

pub(super) async fn out_of_order() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut config = config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["repeat_copies"] = json!(2);
    let (_directory, _proxy) = start_atomic(&config, [reservation]).await;
    send_out_of_order(proxy_addr, &origin).await;
}

async fn send_out_of_order(proxy_addr: std::net::SocketAddr, origin: &tokio::net::UdpSocket) {
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [head, tail] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(head, tail);
    timeout(Duration::from_secs(8), async {
        let association = opens(proxy_addr).await;
        send_initial(&association, tail).await;
        let peer = receive_datagrams(origin, [tail.as_slice()]).await;

        // Keep the origin silent until the head and its copies arrive.
        assert_eq!(exchange(&association, origin, head, 3).await, peer);
        no_extra_copy(origin).await;
    })
    .await
    .expect("the out-of-order QUIC Initial exchange did not complete");
}

pub(super) async fn negotiate_versions() {
    let v2 = blazecore_test_support::quic::rfc9369_v2_client_initial();
    let v1 = quinn_initial().await;
    check_versions(&v1, &v2);

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (version_server, _) = super::super::http3::origin();
    let version_addr = version_server.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = version_config(proxy_addr, &origin, &v1, &v2);
    let (_directory, _proxy) = start_atomic(&config, [reservation]).await;
    exchange_versions(proxy_addr, &origin, &v1, &v2, version_addr).await;
}

fn check_versions(v1: &[u8], v2: &[u8]) {
    assert_eq!(&v2[1..5], &0x6b33_43cf_u32.to_be_bytes());
    assert_eq!(&v1[1..5], &1_u32.to_be_bytes());
    let v1_dcid_len = usize::from(v1[5]);
    assert!(v1_dcid_len >= 8);
    assert_ne!(&v1[6..6 + v1_dcid_len], &v2[6..14]);
}

fn version_config(
    proxy_addr: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    v1: &[u8],
    v2: &[u8],
) -> Value {
    let mut config = config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["repeat"] = json!({
        "strategy": "quic_initial_repeat",
        "repeat_copies": 2,
        "max_initial_datagrams": 2,
        "max_repeat_payload_bytes": 2 * v2.len() + v1.len(),
    });
    config
}

async fn exchange_versions(
    proxy_addr: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    v1: &[u8],
    v2: &[u8],
    version_addr: std::net::SocketAddr,
) {
    timeout(Duration::from_secs(8), async {
        let association = opens(proxy_addr).await;
        let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
        let origin_negotiation = negotiate(origin, v2, version_addr);
        let (reply, (negotiation, peer)) = tokio::join!(
            association.send_to_with_timeout(destination, v2, Duration::from_secs(3)),
            origin_negotiation,
        );
        assert_eq!(reply.unwrap(), negotiation);

        // The fixture supplies the independent v1 flight. Only one copy fits after the v2 copies.
        assert_eq!(exchange(&association, origin, v1, 2).await, peer);
        no_extra_copy(origin).await;
    })
    .await
    .expect("the local QUIC Version Negotiation exchange did not complete");
}

async fn assert_fragmented_client_hello_repeats_once(
    proxy: SocketAddr,
    origin: &UdpSocket,
    later_initial: &[u8],
) {
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let [first, second] = flight.as_slice() else {
        panic!("expected two Quinn Initial datagrams");
    };
    assert_ne!(first, second);
    let association = opens(proxy).await;
    let peer = exchange_fragmented_flight(&association, origin, first, second).await;

    for datagram in [first.as_slice(), second.as_slice(), later_initial] {
        assert_eq!(exchange(&association, origin, datagram, 1).await, peer);
    }
    no_extra_copy(origin).await;
    assert_late_initial_is_forwarded_without_repeat(proxy, origin, first, second).await;
}

async fn assert_late_initial_is_forwarded_without_repeat(
    proxy: SocketAddr,
    origin: &UdpSocket,
    first: &[u8],
    second: &[u8],
) {
    let association = opens(proxy).await;
    send_initial(&association, first).await;
    let peer = receive_datagrams(origin, [first, first]).await;

    sleep(FIRST_DATAGRAM_PEEK.timeout + Duration::from_millis(50)).await;

    assert_eq!(exchange(&association, origin, second, 1).await, peer);
    no_extra_copy(origin).await;
}

async fn exchange_fragmented_flight(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    first: &[u8],
    second: &[u8],
) -> SocketAddr {
    send_initial(association, first).await;
    send_initial(association, first).await;
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let (response, peer) = tokio::join!(
        association.send_to_with_timeout(destination, second, Duration::from_secs(3)),
        response_after(origin, [first, first, first, second, second]),
    );
    assert_eq!(response.unwrap(), b"accepted");
    peer
}

fn config(address: SocketAddr, origin: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "address": address,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"network": "udp"},
                "anti_dpi": "repeat",
                "override_address": origin,
            }]
        }
    ])
}

async fn negotiate(
    origin: &tokio::net::UdpSocket,
    v2: &[u8],
    version_addr: std::net::SocketAddr,
) -> (Vec<u8>, SocketAddr) {
    let peer = receive_datagrams(origin, [v2; 3]).await;
    // The owned Quinn endpoint supports v1 and generates Version Negotiation for v2.
    origin.send_to(v2, version_addr).await.unwrap();
    let mut datagram = [0; 128];
    let (len, server) = origin.recv_from(&mut datagram).await.unwrap();
    assert_eq!(server, version_addr);
    let negotiation = &datagram[..len];
    assert_eq!(&negotiation[1..5], &[0; 4]);
    assert_eq!(&negotiation[5..7], &[0, 8]);
    assert_eq!(&negotiation[7..15], &v2[6..14]);
    let (versions, remainder) = negotiation[15..].as_chunks::<4>();
    assert!(remainder.is_empty());
    assert!(versions.contains(&1_u32.to_be_bytes()));
    origin.send_to(negotiation, peer).await.unwrap();
    (negotiation.to_vec(), peer)
}
