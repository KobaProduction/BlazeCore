use super::*;
use tokio::io::AsyncReadExt;
use tokio::io::DuplexStream;

fn open_client(router: &mut UdpRouter<'_>, destination: &NetLocation) -> DuplexStream {
    let (stream, peer) = tokio::io::duplex(16384);
    router.sessions.insert(
        0,
        RoutingSession::new(
            destination.clone(),
            0,
            destination.clone(),
            LookupKey::Destination(destination.clone()),
            Box::new(crate::xudp::client_stream::XudpClientStream::new(
                Box::new(stream),
                destination.clone(),
            )),
        ),
    );
    let key = LookupKey::Destination(destination.clone());
    reserve(&mut router.session_lookup, &key);
    router.session_lookup.activate(&key, 0);
    peer
}

async fn check_frame(peer: &mut DuplexStream, size: usize, status: SessionStatus) {
    let metadata_len = peer.read_u16().await.unwrap();
    let mut wire = BytesMut::new();
    wire.put_u16(metadata_len);
    wire.resize(2 + metadata_len as usize + 2 + size, 0);
    peer.read_exact(&mut wire[2..]).await.unwrap();
    let (metadata, payload) = crate::xudp::frame::decode_frame(&mut wire)
        .unwrap()
        .unwrap();
    assert_eq!(metadata.status, status);
    assert_eq!(payload, vec![42; size]);
    assert!(wire.is_empty());
}

async fn send_oversized() {
    let destination = NetLocation::from_str("127.0.0.1:443", None).unwrap();
    let source = PacketSource::default();
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = test_router(&mut server);
    let mut peer = open_client(&mut router, &destination);
    for (size, status) in [(7526, SessionStatus::New), (5, SessionStatus::Keep)] {
        source.packets.lock().unwrap().extend([
            (destination.clone(), vec![0; 7527]),
            (destination.clone(), vec![42; size]),
        ]);
        router.poll_outbound(
            &mut Context::from_waker(futures::task::noop_waker_ref()),
            false,
        );
        assert!(!router.sessions[&0].remote_directions.write_closed());
        check_frame(&mut peer, size, status).await;
    }
}
#[tokio::test]
async fn oversized_xudp_packets_do_not_disable_the_router_destination() {
    tokio::time::timeout(Duration::from_secs(5), send_oversized())
        .await
        .unwrap();
}

fn server(input: BytesMut) -> ServerStream {
    let xudp = XudpMessageStream::new(Box::new(PendingByteStream {
        input: input.to_vec(),
        offset: 0,
    }));
    ServerStream::Session(Box::new(xudp))
}
fn input_frames(destination: &NetLocation, expected: &[Vec<u8>]) -> BytesMut {
    let mut input = BytesMut::new();
    for (index, payload) in expected.iter().enumerate() {
        append_xudp_frame(
            &mut input,
            10,
            if index == 0 {
                SessionStatus::New
            } else {
                SessionStatus::Keep
            },
            Some(destination.clone()),
            Some(payload),
        );
    }
    input
}
fn install(
    router: &mut UdpRouter<'_>,
    destination: NetLocation,
    state: &Arc<RemoteState>,
    expiry: Option<delay_queue::Key>,
) {
    let mut session = RoutingSession::new(
        destination.clone(),
        1,
        destination,
        LookupKey::SessionId(1),
        Box::new(RecordingRemote {
            state: state.clone(),
        }),
    );
    session.expiry_key = expiry;
    router.sessions.insert(0, session);
    let key = LookupKey::SessionId(1);
    reserve(&mut router.session_lookup, &key);
    router.session_lookup.activate(&key, 0);
}
#[tokio::test]
async fn pending_packets_keep_order_and_a_single_flow_burst_uses_bounded_backpressure() {
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let expected: Vec<Vec<u8>> = (0..20).map(|i| vec![i]).collect();
    let mut server = server(input_frames(&destination, &expected));
    let mut router = test_router(&mut server);
    let state = Arc::new(RemoteState::default());
    state.blocked.store(true, Ordering::SeqCst);
    install(&mut router, destination, &state, None);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    router.poll_outbound(&mut cx, false);
    assert_eq!(router.outgoing.writes.len(), REMOTE_WRITE_POOL_SIZE);
    assert_eq!(router.outgoing.pool.created_count, REMOTE_WRITE_POOL_SIZE);
    state.blocked.store(false, Ordering::SeqCst);
    router.poll_outbound(&mut cx, false);
    assert_eq!(*state.writes.lock().unwrap(), expected);
    assert!(router.outgoing.writes.is_empty());
}

fn append_xudp_frame(
    output: &mut BytesMut,
    session_id: u16,
    status: SessionStatus,
    destination: Option<NetLocation>,
    payload: Option<&[u8]>,
) {
    FrameMetadata {
        session_id,
        status,
        option: if payload.is_some() {
            FrameOption::new().with_data()
        } else {
            FrameOption::new()
        },
        network: destination.as_ref().map(|_| TargetNetwork::Udp),
        target: destination,
    }
    .encode(output)
    .unwrap();
    if let Some(payload) = payload {
        output.put_u16(payload.len() as u16);
        output.extend_from_slice(payload);
    }
}
fn at_capacity(address: &Address, default_destination: &NetLocation) -> BytesMut {
    let mut input = BytesMut::new();
    append_xudp_frame(
        &mut input,
        10,
        SessionStatus::New,
        Some(default_destination.clone()),
        Some(b"before limit"),
    );
    for port in 2..=MAX_XUDP_ROUTES as u16 {
        append_xudp_frame(
            &mut input,
            10,
            SessionStatus::Keep,
            Some(NetLocation::new(address.clone(), port)),
            Some(b"fill"),
        );
    }
    input
}
fn overflow(mut input: BytesMut) -> BytesMut {
    append_overflow(&mut input);
    append_xudp_frame(
        &mut input,
        10,
        SessionStatus::Keep,
        None,
        Some(b"after limit"),
    );
    append_xudp_frame(&mut input, 10, SessionStatus::End, None, None);
    input
}
fn append_overflow(input: &mut BytesMut) {
    let overflow_destination = NetLocation::new(
        Address::Hostname("cap-probe.invalid".to_string()),
        MAX_XUDP_ROUTES as u16 + 1,
    );
    for _ in 0..2 {
        append_xudp_frame(
            input,
            10,
            SessionStatus::Keep,
            Some(overflow_destination.clone()),
            Some(b"overflow"),
        );
    }
}
fn saturate(router: &mut UdpRouter<'_>) {
    for index in 0..MAX_PENDING_CREATES {
        router.startup.pending.push(PendingSessionCreate {
            route: PendingRoute::new(BlockCache::Destination),
            lookup_key: LookupKey::SessionId(10_000 + index as u64),
            destination: NetLocation::new(
                Address::Ipv4("192.0.2.1".parse().unwrap()),
                index as u16 + 1,
            ),
            session_id: 10_000 + index as u64,
            packets: Vec::new(),
            quic: None,
            future: Box::pin(std::future::pending()),
        });
    }
}
fn check_overflow(router: &mut UdpRouter<'_>, state: &RemoteState, resolver_calls: &AtomicUsize) {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert_eq!(router.poll_read_server(&mut cx), (true, true));
    assert!(!router.server_directions.read_closed());
    assert!(router.sessions.is_empty());
    assert!(router.lifecycle.shutdowns.is_empty());
    assert_eq!(
        *state.writes.lock().unwrap(),
        vec![b"before limit".to_vec(), b"after limit".to_vec()]
    );
    assert_eq!(state.shutdown_polls.load(Ordering::SeqCst), 0);
    assert_eq!(state.drops.load(Ordering::SeqCst), 1);
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn route_overflow_preserves_existing_route_and_end_cancels_remote() {
    let address = Address::Ipv4("127.0.0.1".parse().unwrap());
    let default_destination = NetLocation::new(address.clone(), 1);
    let mut server = server(overflow(at_capacity(&address, &default_destination)));
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let resolver: Arc<dyn Resolver> = Arc::new(CountingFailingResolver {
        calls: Arc::clone(&resolver_calls),
    });
    let mut router = router_fixture(&mut server, selector, resolver, false);
    let state = Arc::new(RemoteState::default());
    let expiry = router
        .lifecycle
        .expiry
        .insert(0, Duration::from_secs(SESSION_TIMEOUT_SECS));
    install(&mut router, default_destination, &state, Some(expiry));
    saturate(&mut router);
    check_overflow(&mut router, &state, &resolver_calls);
}
