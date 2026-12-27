use super::*;
#[tokio::test]
async fn only_a_valid_packet_can_claim_an_association() {
    for invalid in [vec![0; 2], vec![0, 0, 1, 1, 127, 0, 0, 1, 0, 53]] {
        let (mut relay, tx) = association().await;
        let client = "127.0.0.1:1234".parse().unwrap();
        let target = NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let mut packet = Vec::new();
        encode_socks5_udp_packet(&target, b"", &mut packet);
        offer(&tx, client, &packet, invalid).await;
        let mut output = [0; 64];
        let mut output = ReadBuf::new(&mut output);
        let read_target = std::future::poll_fn(|cx| {
            Pin::new(&mut relay).poll_read_targeted_message(cx, &mut output)
        })
        .await
        .unwrap();
        assert_eq!(read_target, target);
        assert!(output.filled().is_empty());
        assert_eq!(relay.client_addr, Some(client));
        check_port(&mut relay, &tx, &mut output, client, &packet).await;
        deliver(&mut relay, tx, &mut output, client, target).await;
    }
}
type Channel = mpsc::Sender<Datagram>;
async fn association() -> (Socks5UdpRelayStream, Channel) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let control_peer = "[::ffff:127.0.0.1]:4321".parse().unwrap();
    let mut relay = Socks5UdpRelayStream::new(socket, control_peer);
    assert!(!relay.targeted_eof_on_empty());
    let (tx, rx) = mpsc::channel(8);
    relay.receiver = rx;
    (relay, tx)
}
async fn offer(tx: &Channel, client: SocketAddr, packet: &[u8], invalid: Vec<u8>) {
    let foreign: SocketAddr = "127.0.0.2:5678".parse().unwrap();
    tx.send((packet.into(), foreign)).await.unwrap();
    tx.send((invalid.into_boxed_slice(), client)).await.unwrap();
    tx.send((packet.into(), client)).await.unwrap();
}
async fn check_port(
    relay: &mut Socks5UdpRelayStream,
    tx: &Channel,
    output: &mut ReadBuf<'_>,
    client: SocketAddr,
    packet: &[u8],
) {
    let other_port = "127.0.0.1:5678".parse().unwrap();
    tx.send((packet.into(), other_port)).await.unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(
        Pin::new(&mut *relay)
            .poll_read_targeted_message(&mut cx, output)
            .is_pending()
    );
    assert_eq!(relay.client_addr, Some(client));
}
async fn deliver(
    relay: &mut Socks5UdpRelayStream,
    tx: Channel,
    output: &mut ReadBuf<'_>,
    client: SocketAddr,
    target: NetLocation,
) {
    let mut packet = Vec::new();
    encode_socks5_udp_packet(&target, b"valid", &mut packet);
    tx.send((packet.into_boxed_slice(), client)).await.unwrap();
    let read_target =
        std::future::poll_fn(|cx| Pin::new(&mut *relay).poll_read_targeted_message(cx, output))
            .await
            .unwrap();
    assert_eq!(read_target, target);
    assert_eq!(output.filled(), b"valid");

    drop(tx);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        Pin::new(relay).poll_read_targeted_message(&mut cx, output),
        Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
    ));
}

#[tokio::test]
async fn relay_matches_ipv6_scope_without_using_the_control_port_or_flowinfo() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let scoped =
        |port, flowinfo, scope| std::net::SocketAddrV6::new(address, port, flowinfo, scope).into();
    let relay = Socks5UdpRelayStream::new(socket, scoped(4321, 0, 3));
    assert!(relay.accepts_client(scoped(1234, 1, 3)));
    assert!(!relay.accepts_client(scoped(1234, 0, 4)));
}

#[test]
fn reply_storage_reuses_capacity_without_retaining_previous_packet() {
    let mut packet = Vec::with_capacity(1024);
    let pointer = packet.as_ptr();
    for location in ["[::1]:53", "127.0.0.1:123", "example.com:443"] {
        let location = NetLocation::from_str(location, None).unwrap();
        for payload in [b"longer payload".as_slice(), b"", b"short"] {
            encode_socks5_udp_packet(&location, payload, &mut packet);
            assert_eq!(packet.as_ptr(), pointer);
            let (decoded_location, decoded_payload) = parse_socks5_udp_packet(&packet).unwrap();
            assert_eq!(decoded_location, location);
            assert_eq!(decoded_payload, payload);
        }
    }
}

#[tokio::test]
async fn dropping_quiet_relay_releases_reader_and_socket() {
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let relay = Socks5UdpRelayStream::new(socket, "127.0.0.1:1234".parse().unwrap());
    let socket = Arc::downgrade(&relay.socket);
    let reader = relay.reader_task.as_ref().unwrap().abort_handle();
    tokio::task::yield_now().await;
    drop(relay);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while !reader.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(socket.upgrade().is_none());
}

#[test]
fn test_parse_ipv4_packet() {
    // RSV(2) + FRAG(1) + ATYP(1) + IPv4(4) + PORT(2) + DATA
    let packet = [
        0x00, 0x00, // RSV
        0x00, // FRAG
        0x01, // ATYP = IPv4
        0x08, 0x08, 0x08, 0x08, // 8.8.8.8
        0x00, 0x35, // port 53
        0x48, 0x65, 0x6c, 0x6c, 0x6f, // "Hello"
    ];

    let (location, payload) = parse_socks5_udp_packet(&packet).unwrap();
    assert_eq!(
        location.address(),
        &Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8))
    );
    assert_eq!(location.port(), 53);
    assert_eq!(payload, b"Hello");
}

#[test]
fn test_parse_ipv6_packet() {
    // RSV(2) + FRAG(1) + ATYP(1) + IPv6(16) + PORT(2) + DATA
    let mut packet = vec![
        0x00, 0x00, // RSV
        0x00, // FRAG
        0x04, // ATYP = IPv6
    ];
    // 2001:4860:4860::8888
    packet.extend_from_slice(&[
        0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88,
        0x88,
    ]);
    packet.extend_from_slice(&[0x00, 0x35]); // port 53
    packet.extend_from_slice(b"Hello");

    let (location, payload) = parse_socks5_udp_packet(&packet).unwrap();
    assert!(matches!(location.address(), Address::Ipv6(_)));
    assert_eq!(location.port(), 53);
    assert_eq!(payload, b"Hello");
}

#[test]
fn test_parse_domain_packet() {
    // RSV(2) + FRAG(1) + ATYP(1) + LEN(1) + DOMAIN + PORT(2) + DATA
    let mut packet = vec![
        0x00, 0x00, // RSV
        0x00, // FRAG
        0x03, // ATYP = domain
        0x0b, // length = 11
    ];
    packet.extend_from_slice(b"example.com");
    packet.extend_from_slice(&[0x00, 0x50]); // port 80
    packet.extend_from_slice(b"GET /");

    let (location, payload) = parse_socks5_udp_packet(&packet).unwrap();
    assert_eq!(
        location.address(),
        &Address::Hostname("example.com".to_string())
    );
    assert_eq!(location.port(), 80);
    assert_eq!(payload, b"GET /");
}

#[test]
fn test_encode_ipv4_packet() {
    let location = NetLocation::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53);
    let mut packet = Vec::new();
    encode_socks5_udp_packet(&location, b"Hello", &mut packet);

    // Verify by parsing it back
    let (parsed_loc, payload) = parse_socks5_udp_packet(&packet).unwrap();
    assert_eq!(parsed_loc.address(), location.address());
    assert_eq!(parsed_loc.port(), location.port());
    assert_eq!(payload, b"Hello");
}

#[test]
fn test_roundtrip_domain() {
    let location = NetLocation::new(Address::Hostname("dns.google".to_string()), 443);
    let original_payload = b"test data";
    let mut packet = Vec::new();
    encode_socks5_udp_packet(&location, original_payload, &mut packet);

    let (parsed_loc, payload) = parse_socks5_udp_packet(&packet).unwrap();
    assert_eq!(parsed_loc.address(), location.address());
    assert_eq!(parsed_loc.port(), location.port());
    assert_eq!(payload, original_payload);
}

#[test]
fn short_domain_headers_allow_empty_payloads_and_require_a_complete_address() {
    let mut packet = Vec::new();
    for hostname in ["a", "ab"] {
        let target = NetLocation::new(Address::Hostname(hostname.into()), 443);
        encode_socks5_udp_packet(&target, b"", &mut packet);
        assert_eq!(packet.len(), 7 + hostname.len());
        let (decoded, payload) = parse_socks5_udp_packet(&packet).unwrap();
        assert_eq!(decoded, target);
        assert!(payload.is_empty());
        assert!(parse_socks5_udp_packet(&packet[..packet.len() - 1]).is_err());
    }
    let zero_length = [0, 0, 0, ADDR_TYPE_DOMAIN_NAME, 0, 1, 0xbb, 1, 2, 3];
    assert!(parse_socks5_udp_packet(&zero_length[..7]).is_err());
    assert!(parse_socks5_udp_packet(&zero_length).is_err());
}

#[test]
fn test_reject_fragmented() {
    let packet = [
        0x00, 0x00, // RSV
        0x01, // FRAG = 1 (fragmented!)
        0x01, // ATYP = IPv4
        0x08, 0x08, 0x08, 0x08, 0x00, 0x35, 0x48, 0x65, 0x6c, 0x6c, 0x6f,
    ];

    let result = parse_socks5_udp_packet(&packet);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("fragmentation"));
}

#[test]
fn test_reject_bad_reserved() {
    let packet = [
        0x00, 0x01, // RSV = bad!
        0x00, 0x01, 0x08, 0x08, 0x08, 0x08, 0x00, 0x35,
    ];

    let result = parse_socks5_udp_packet(&packet);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("reserved"));
}
