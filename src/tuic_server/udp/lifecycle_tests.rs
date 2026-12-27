use super::*;
use tokio::net::UdpSocket;

async fn connect(
    server: &quinn::Endpoint,
    client: &quinn::Endpoint,
) -> (quinn::Connection, quinn::Connection) {
    let (peer, connection) = tokio::join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await },
    );
    (peer.unwrap(), connection.unwrap())
}

fn packet<'a>(
    assoc_id: u16,
    packet_id: u16,
    destination: NetLocation,
    payload: &'a [u8],
) -> UdpPacket<'a> {
    UdpPacket {
        assoc_id,
        packet_id,
        frag_total: 1,
        frag_id: 0,
        remote_location: Some(destination),
        payload_fragment: payload,
    }
}
#[tokio::test]
async fn refused_udp_association_releases_the_session_slot() {
    timeout(Duration::from_secs(10), refuse()).await.unwrap();
}
async fn refuse() {
    let (server, client) = crate::quic_endpoint::test_endpoints();
    let (_peer, connection) = connect(&server, &client).await;
    let source = connection.remote_address();
    let open_udp: OpenUdpAssociation = Arc::new(move |address| {
        assert_eq!(address, source);
        Err(crate::resources::exhausted())
    });
    let resources = crate::resources::test_support::new_scope(Default::default());
    let map = Arc::new(UdpState::new(&resources, open_udp));
    let cancel = CancellationToken::new();
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    for stream in [false, true] {
        let query = packet(1, 0, destination.clone(), b"query");
        let error = process_udp_packet(&connection, &map, query, stream, &cancel).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(map.sessions.is_empty());
        assert_eq!(map.slots.snapshot().active, 0);
    }
}

#[tokio::test]
async fn udp_session_keeps_first_reply_mode_and_releases_real_tasks() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    timeout(Duration::from_secs(10), async {
        for initial_stream_mode in [false, true] {
            check_mode(&resources, initial_stream_mode).await;
        }
    })
    .await
    .unwrap();
}
async fn check_mode(resources: &Arc<ResourceScope>, initial_stream_mode: bool) {
    let (server, client) = crate::quic_endpoint::test_endpoints_with_config(|config| {
        configure_transport(config, crate::config::GlobalLimits::default());
    });
    let (peer, connection) = connect(&server, &client).await;
    let relay = Relay {
        peer,
        connection,
        map: session_map(resources),
        parent: CancellationToken::new(),
        socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    };
    check_generations(&relay, initial_stream_mode).await;
    relay.connection.close(0u32.into(), b"done");
}
fn session_map(resources: &Arc<ResourceScope>) -> UdpSessionMap {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            resources,
        )
        .unwrap(),
    );
    let open_udp = routed_association_opener(selector, resolver, resources);
    Arc::new(UdpState::new(resources, open_udp))
}
struct Relay {
    peer: quinn::Connection,
    connection: quinn::Connection,
    map: UdpSessionMap,
    parent: CancellationToken,
    socket: UdpSocket,
}
impl Relay {
    async fn roundtrip(&self, payload: [u8; 3], first_mode: bool) {
        let receive_mode = first_mode ^ (payload[1] != 0);
        let target = self.socket.local_addr().unwrap();
        let destination = NetLocation::from_ip_addr(target.ip(), target.port());
        let request = packet(7, payload[1] as u16, destination.clone(), &payload);
        process_udp_packet(
            &self.connection,
            &self.map,
            request,
            receive_mode,
            &self.parent,
        )
        .unwrap();
        self.echo(payload).await;
        self.check_reply(first_mode, destination, payload).await;
    }
    async fn echo(&self, payload: [u8; 3]) {
        let socket = &self.socket;
        let mut request = [0; 64];
        let (length, source) = socket.recv_from(&mut request).await.unwrap();
        assert_eq!(&request[..length], &payload);
        socket.send_to(&payload, source).await.unwrap();
    }
    async fn check_reply(&self, first_mode: bool, destination: NetLocation, payload: [u8; 3]) {
        let peer = &self.peer;
        let map = &self.map;
        let (stream_mode, wire) = tokio::select! {
            _stream = peer.accept_uni() => (true, _stream.unwrap().read_to_end(1024).await.unwrap()),
            _data = peer.read_datagram() => (false, _data.unwrap().to_vec()),
        };
        assert_eq!(stream_mode, first_mode);
        let reply = parse_udp_packet(&wire).unwrap();
        assert_eq!(reply.assoc_id, 7);
        assert_eq!(reply.remote_location, Some(destination.clone()));
        assert_eq!(reply.payload_fragment, payload);
        assert_eq!(map.sessions.len(), 1);
        assert_eq!(map.slots.snapshot().active, 1);
    }
}
async fn release(map: &UdpSessionMap, parent: &CancellationToken, generation: u8) {
    let (relay, task, child) = {
        let entry = map.sessions.get(&7).unwrap();
        (
            Arc::downgrade(&entry.send_socket),
            entry.task.clone().unwrap(),
            entry.cancel_token.clone(),
        )
    };
    if generation == 1 {
        cancel_task(parent, &task).await;
    }
    map.sessions.remove(&7);
    while relay.upgrade().is_some() || !task.is_finished() {
        tokio::task::yield_now().await;
    }
    assert!(child.is_cancelled());
    assert_eq!(map.slots.snapshot().active, 0);
}

#[test]
fn truncated_payload_with_absent_address_is_rejected() {
    assert!(parse_udp_packet(&[5, 2, 0, 1, 0, 1, 2, 1, 0, 1, 0xff]).is_err());
    let mut packet = vec![5, 2, 0, 1, 0, 1, 1, 0, 0, 3, 1, 127, 0, 0, 1, 0, 53];
    packet.extend_from_slice(b"dns");
    assert_eq!(parse_udp_packet(&packet).unwrap().payload_fragment, b"dns");
    for len in 0..packet.len() {
        assert!(parse_udp_packet(&packet[..len]).is_err());
    }
    for count in [0, 1, 2, 255] {
        for id in 0..=255 {
            packet[6] = count;
            packet[7] = id;
            assert_eq!(parse_udp_packet(&packet).is_ok(), count != 0 && id < count);
        }
    }
}

#[tokio::test]
async fn map_removal_releases_reply_task() {
    let (map, socket) = setup();
    let weak = Arc::downgrade(&socket);
    let token = CancellationToken::new();
    let task = spawn(&map, socket, &token);
    let snapshot = map
        .sessions
        .get(&1)
        .map(|entry| entry.value().clone())
        .unwrap();
    map.sessions.remove(&1);
    assert!(!token.is_cancelled());
    drop(snapshot);
    assert!(token.is_cancelled());
    let _ = task.await;
    assert!(weak.upgrade().is_none());
}
fn setup() -> (UdpSessionMap, Arc<UdpAssociation>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let open_udp = routed_association_opener(
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    );
    let socket = open_udp(SocketAddr::from(([127, 0, 0, 1], 12345))).unwrap();
    let map: UdpSessionMap = Arc::new(UdpState::new(&resources, open_udp));
    (map, socket)
}
fn spawn(
    map: &UdpSessionMap,
    socket: Arc<UdpAssociation>,
    token: &CancellationToken,
) -> JoinHandle<()> {
    let task_socket = socket.clone();
    let task = tokio::spawn(async move {
        let _socket = task_socket;
        std::future::pending::<()>().await;
    });
    let session = Arc::new(UdpSession {
        send_socket: socket,
        cancel_token: token.clone(),
        task: Some(task.abort_handle()),
        _permit: None,
    });
    map.sessions.insert(1, session);
    task
}

async fn check_generations(relay: &Relay, initial_stream_mode: bool) {
    for generation in 0..2 {
        let first_mode = initial_stream_mode ^ (generation != 0);
        for index in 0..2 {
            let payload = [generation, index, 42];
            relay.roundtrip(payload, first_mode).await;
        }
        release(&relay.map, &relay.parent, generation).await;
    }
}

async fn cancel_task(parent: &CancellationToken, task: &tokio::task::AbortHandle) {
    parent.cancel();
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
}
