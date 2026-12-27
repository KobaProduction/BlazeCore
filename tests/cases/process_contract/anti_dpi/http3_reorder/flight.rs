use super::*;

async fn observe_native_order(
    socks: &Socks5UdpAssociation,
    relay: &UdpSocket,
    flight: &[Vec<u8>],
    order: NativeOrder<'_>,
) -> (SocketAddr, Vec<Vec<u8>>) {
    let target = relay.local_addr().unwrap();
    let positions: Vec<_> = match order {
        NativeOrder::InOrder => (0..flight.len()).collect(),
        NativeOrder::Reversed => (0..flight.len()).rev().collect(),
        NativeOrder::Paced(positions) => positions.to_vec(),
    };
    assert_eq!(positions.len(), flight.len());
    let send = async {
        for packet in flight {
            send_socks(socks, target, packet).await;
        }
    };
    let receive = receive_native(relay, flight, positions, order);
    let (observed, ()) = tokio::join!(biased; receive, send);
    observed
}

async fn receive_native(
    relay: &UdpSocket,
    flight: &[Vec<u8>],
    positions: Vec<usize>,
    order: NativeOrder<'_>,
) -> (SocketAddr, Vec<Vec<u8>>) {
    let mut native = Vec::with_capacity(flight.len());
    let mut peer = None;
    let mut previous_arrival = None;
    for (index, expected) in positions.into_iter().enumerate() {
        let (packet, sender) = datagram(relay).await;
        let arrival = Instant::now();
        assert_eq!(*peer.get_or_insert(sender), sender);
        assert!(sender.ip().is_loopback());
        assert!(
            packet == flight[expected],
            "the selected Direct socket produced a different Initial at index {index}"
        );
        assert_pacing(order, index, arrival, previous_arrival);
        previous_arrival = Some(arrival);
        native.push(packet);
    }
    (peer.expect("expected a native Direct peer"), native)
}

fn assert_pacing(
    order: NativeOrder<'_>,
    index: usize,
    arrival: Instant,
    previous_arrival: Option<Instant>,
) {
    if matches!(order, NativeOrder::Paced(_))
        && let Some(previous) = previous_arrival
    {
        let gap = arrival.duration_since(previous);
        assert!(
            gap >= Duration::from_millis(INTER_SEND_DELAY_MS - TIMING_TOLERANCE_MS),
            "the native gap before Initial {index} was only {gap:?}"
        );
    }
}

async fn observed_initial(
    bridge: &UdpSocket,
    client_addr: SocketAddr,
    expected_token: &[u8],
) -> Vec<u8> {
    let (packet, sender) = datagram(bridge).await;
    assert_eq!(sender, client_addr);
    assert!(
        initial_token(&packet) == Some(expected_token),
        "the Initial did not carry the expected validation token"
    );
    assert_eq!(packet.len(), 1200);
    let cid = FixedLengthConnectionIdParser::new(0);
    let (_, tail) =
        PartialDecode::new(BytesMut::from(packet.as_slice()), &cid, &[1], false).unwrap();
    assert!(tail.is_none(), "expected a standalone QUIC v1 Initial");
    packet
}

async fn client_initial_flight(
    bridge: &UdpSocket,
    client_addr: SocketAddr,
    expected_token: &[u8],
    count: usize,
) -> Vec<Vec<u8>> {
    // Collect the genuine client flight before starting the hold at the proxy.
    let mut flight = Vec::with_capacity(count);
    for _ in 0..count {
        let packet = observed_initial(bridge, client_addr, expected_token).await;
        assert!(
            !flight.contains(&packet),
            "expected distinct packets in the initial flight"
        );
        flight.push(packet);
    }
    let first_ids = long_header_ids(&flight[0]);
    assert!(
        flight
            .iter()
            .all(|packet| long_header_ids(packet) == first_ids),
        "all Initials must belong to one client flight"
    );
    flight
}

async fn send_to_origin(relay: &UdpSocket, origin_addr: SocketAddr, flight: &[Vec<u8>]) {
    for packet in flight {
        assert_eq!(
            relay.send_to(packet, origin_addr).await.unwrap(),
            packet.len()
        );
    }
}

fn long_header_ids(packet: &[u8]) -> (&[u8], &[u8]) {
    let (destination_len, fields) = packet[5..].split_first().unwrap();
    let (destination, rest) = fields.split_at(usize::from(*destination_len));
    let (source_len, rest) = rest.split_first().unwrap();
    (destination, &rest[..usize::from(*source_len)])
}

async fn receive_actual_retry(
    relay: &UdpSocket,
    origin_addr: SocketAddr,
    socks: &Socks5UdpAssociation,
    peer: SocketAddr,
) -> Vec<u8> {
    let (retry, sender) = datagram(relay).await;
    assert_eq!(sender, origin_addr);
    assert!(retry_token(&retry).is_some_and(|token| !token.is_empty()));
    assert_eq!(relay.send_to(&retry, peer).await.unwrap(), retry.len());
    let (framed, sender) = datagram(socks.socket()).await;
    assert_eq!(sender, socks.relay_addr());
    let target = SocksDestination::Ip(relay.local_addr().unwrap());
    let header = encode_udp_datagram(&target, &[]).unwrap();
    assert!(
        framed.strip_prefix(header.as_slice()) == Some(retry.as_slice()),
        "the Retry must pass through the same SOCKS association unchanged"
    );
    retry
}

async fn observe_retry_exchange(
    (bridge, client_addr): (&UdpSocket, SocketAddr),
    socks: &Socks5UdpAssociation,
    (relay, origin_addr): (&UdpSocket, SocketAddr),
    order: NativeOrder<'_>,
    initial_datagrams: usize,
) -> (SocketAddr, Vec<Vec<u8>>) {
    let flight = client_initial_flight(bridge, client_addr, &[], initial_datagrams).await;
    let (peer, cold) = observe_native_order(socks, relay, &flight, order).await;
    // As in the Retry loss fixture, only the header-bearing cold Initial elicits Retry.
    let cold_head = &flight[0];
    send_to_origin(relay, origin_addr, std::slice::from_ref(cold_head)).await;
    let retry = receive_actual_retry(relay, origin_addr, socks, peer).await;
    let token = retry_token(&retry).unwrap();
    let (cold_source, retry_source) = retry_ids(cold_head, &retry);
    forward_retry(bridge, client_addr, &retry).await;

    let post_retry = client_initial_flight(bridge, client_addr, token, initial_datagrams).await;
    observe_delayed_cold_initial(socks, relay, cold_head, peer).await;

    let (post_retry_peer, retried) = observe_native_order(socks, relay, &post_retry, order).await;
    assert_eq!(post_retry_peer, peer);
    assert_retried_connection_ids(&retried, retry_source, cold_source);
    send_to_origin(relay, origin_addr, &retried).await;
    (peer, cold.into_iter().chain(retried).collect())
}

async fn forward_retry(bridge: &UdpSocket, client_addr: SocketAddr, retry: &[u8]) {
    assert_eq!(
        bridge.send_to(retry, client_addr).await.unwrap(),
        retry.len()
    );
}

fn retry_ids<'a>(cold_head: &'a [u8], retry: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let (cold_destination, cold_source) = long_header_ids(cold_head);
    let (retry_destination, retry_source) = long_header_ids(retry);
    assert!(
        !retry_source.is_empty()
            && retry_source != cold_destination
            && retry_destination == cold_source,
        "the real Retry must correlate to the cold flight and supply a new destination ID"
    );
    (cold_source, retry_source)
}

async fn observe_delayed_cold_initial(
    socks: &Socks5UdpAssociation,
    relay: &UdpSocket,
    cold_head: &[u8],
    peer: SocketAddr,
) {
    // Let a delayed cold datagram reach the same egress before the fresh flight.
    // Do not feed it to the origin and elicit another Retry.
    send_socks(socks, relay.local_addr().unwrap(), cold_head).await;
    let (delayed, delayed_peer) = datagram(relay).await;
    assert_eq!(delayed_peer, peer);
    assert!(delayed.as_slice() == cold_head);
}

fn assert_retried_connection_ids(retried: &[Vec<u8>], retry_source: &[u8], cold_source: &[u8]) {
    for packet in retried {
        assert!(
            long_header_ids(packet) == (retry_source, cold_source),
            "both post-Retry Initials must carry the new destination ID and the original source ID"
        );
    }
}

async fn relay_remaining_flight(
    relay: &UdpSocket,
    origin_addr: SocketAddr,
    peer: SocketAddr,
    initial_packets: &[Vec<u8>],
    done: &CancellationToken,
) {
    let mut buffer = [0; 4096];
    loop {
        let received = tokio::select! {
            biased;
            _ = done.cancelled() => return,
            _received = relay.recv_from(&mut buffer) => _received,
        };
        let (length, sender) = received.unwrap();
        let payload = &buffer[..length];
        let destination = relay_destination(sender, origin_addr, peer, initial_packets, payload);
        relay.send_to(payload, destination).await.unwrap();
    }
}

fn relay_destination(
    sender: SocketAddr,
    origin_addr: SocketAddr,
    peer: SocketAddr,
    initial_packets: &[Vec<u8>],
    payload: &[u8],
) -> SocketAddr {
    if sender == origin_addr {
        peer
    } else {
        assert_eq!(sender, peer);
        assert!(
            initial_packets
                .iter()
                .all(|initial| initial.as_slice() != payload),
            "the selected Direct socket sent a duplicate Initial"
        );
        origin_addr
    }
}

async fn send_request(
    endpoint: &quinn::Endpoint,
    bridge: &UdpSocket,
    origin_addr: SocketAddr,
    done: &CancellationToken,
    server_done: &Notify,
) {
    get(endpoint, bridge.local_addr().unwrap(), origin_addr, BODY).await;
    // Continue observing after the GET so a leftover hold cannot send a third copy.
    sleep(QUIET_WINDOW).await;
    done.cancel();
    server_done.notify_one();
}

async fn accept_trusted(origin: &quinn::Endpoint, expected_token: &[u8], server_done: &Notify) {
    let incoming = origin.accept().await.unwrap();
    if !expected_token.is_empty() {
        assert!(incoming.remote_address().ip().is_loopback());
        assert!(
            incoming.remote_address_validated(),
            "the origin did not validate the returning client with NEW_TOKEN"
        );
    }
    serve_probe_connection(incoming.await.unwrap(), Reply::Get(Some(BODY)), server_done).await;
}

async fn serve_handshake(
    origin: &quinn::Endpoint,
    relay: &UdpSocket,
    handshake: Handshake<'_>,
    server_done: &Notify,
) {
    match handshake {
        Handshake::Retry { .. } => {
            serve_retry(origin, relay.local_addr().unwrap(), BODY, server_done).await
        }
        Handshake::WithoutRetry { expected_token, .. } => {
            accept_trusted(origin, expected_token, server_done).await;
        }
    }
}

pub(super) async fn check_trusted_h3_order(
    proxy: SocketAddr,
    relay: &UdpSocket,
    (origin, endpoint): (&quinn::Endpoint, &quinn::Endpoint),
    order: NativeOrder<'_>,
    handshake: Handshake<'_>,
) {
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let bridge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let done = CancellationToken::new();
    let server_done = Notify::new();
    let route = Route::new(&bridge, &socks, relay, endpoint, origin);
    let request = send_request(endpoint, &bridge, route.origin_addr, &done, &server_done);
    let serve = serve_handshake(origin, relay, handshake, &server_done);
    let forward = route.forward(order, handshake, &done);
    timeout(TEST_TIMEOUT, async {
        tokio::join!(request, serve, forward)
    })
    .await
    .expect("trusted HTTP/3 did not complete over the observed QUIC path");
}

struct Route<'a> {
    bridge: &'a UdpSocket,
    client_addr: SocketAddr,
    socks: &'a Socks5UdpAssociation,
    relay: &'a UdpSocket,
    origin_addr: SocketAddr,
}
impl<'a> Route<'a> {
    fn new(
        bridge: &'a UdpSocket,
        socks: &'a Socks5UdpAssociation,
        relay: &'a UdpSocket,
        endpoint: &quinn::Endpoint,
        origin: &quinn::Endpoint,
    ) -> Self {
        let client_addr = endpoint.local_addr().unwrap();
        let origin_addr = origin.local_addr().unwrap();
        Self {
            bridge,
            socks,
            relay,
            client_addr,
            origin_addr,
        }
    }
    async fn with_retry(
        &self,
        order: NativeOrder<'_>,
        initial_datagrams: usize,
    ) -> (SocketAddr, Vec<Vec<u8>>) {
        observe_retry_exchange(
            (self.bridge, self.client_addr),
            self.socks,
            (self.relay, self.origin_addr),
            order,
            initial_datagrams,
        )
        .await
    }

    async fn without_retry(
        &self,
        order: NativeOrder<'_>,
        expected_token: &[u8],
        initial_datagrams: usize,
    ) -> (SocketAddr, Vec<Vec<u8>>) {
        let flight = client_initial_flight(
            self.bridge,
            self.client_addr,
            expected_token,
            initial_datagrams,
        )
        .await;
        if initial_datagrams == WIDE_FLIGHT || matches!(order, NativeOrder::Paced(_)) {
            // This is before any bytes reach the origin or the profile starts its hold.
            assert!(
                timeout(Duration::from_millis(20), datagram(self.bridge))
                    .await
                    .is_err(),
                "the hybrid client emitted more than {initial_datagrams} initial datagrams"
            );
        }
        let (peer, flight) = observe_native_order(self.socks, self.relay, &flight, order).await;
        send_to_origin(self.relay, self.origin_addr, &flight).await;
        (peer, flight)
    }
    async fn observe(
        &self,
        order: NativeOrder<'_>,
        handshake: Handshake<'_>,
    ) -> (SocketAddr, Vec<Vec<u8>>) {
        match handshake {
            Handshake::Retry { initial_datagrams } => {
                self.with_retry(order, initial_datagrams).await
            }
            Handshake::WithoutRetry {
                expected_token,
                initial_datagrams,
            } => {
                self.without_retry(order, expected_token, initial_datagrams)
                    .await
            }
        }
    }
    async fn forward(
        &self,
        order: NativeOrder<'_>,
        handshake: Handshake<'_>,
        done: &CancellationToken,
    ) {
        let (peer, initials) = self.observe(order, handshake).await;
        tokio::join!(
            bridge_socks(
                self.bridge,
                self.client_addr,
                self.socks,
                self.relay.local_addr().unwrap(),
                done
            ),
            relay_remaining_flight(self.relay, self.origin_addr, peer, &initials, done),
        );
    }
}
