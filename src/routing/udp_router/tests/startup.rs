use super::*;
#[derive(Debug)]
struct StalledResolver;
impl Resolver for StalledResolver {
    fn resolve_location(
        &self,
        _: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        Box::pin(std::future::pending())
    }
}
fn stalled(server: &mut ServerStream) -> UdpRouter<'_> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(StalledResolver);
    let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![crate::address::NetLocationMask::from("0.0.0.0/0").unwrap()],
        ConnectAction::new_allow(None, build_direct_chain_group(resolver.clone(), &resources)),
    )]));
    router_fixture(server, selector, resolver, false)
}
fn fill(
    router: &mut UdpRouter<'_>,
    source: &PacketSource,
    destination: &NetLocation,
) -> Vec<*const u8> {
    seed_pending(router, LookupKey::Destination(destination.clone()), b"");
    for i in 1..=4 {
        queue(source, destination, &[i]);
    }
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.poll_read_server(&mut cx);
    assert_eq!(router.startup.pending[0].packets.len(), 4);
    assert_eq!(router.startup.queue_drops, 1);
    assert_eq!(router.startup.slots.snapshot().active, 4);
    assert_eq!(router.startup.bytes.snapshot().active, 3);
    router.startup.pending[0]
        .packets
        .iter()
        .map(|packet| packet.data.as_ptr())
        .collect()
}
fn exhaust(router: &mut UdpRouter<'_>) -> Vec<Box<[u8]>> {
    let mut held = Vec::new();
    while let Some(buffer) = router.outgoing.pool.acquire() {
        held.push(buffer);
    }
    held
}
fn blocked(router: &mut UdpRouter<'_>, pointers: &[*const u8]) -> Arc<RemoteState> {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let state = Arc::new(RemoteState::default());
    state.blocked.store(true, Ordering::SeqCst);
    finish_setup(router, state.clone());
    assert_eq!(router.startup.slots.snapshot().active, 4);
    assert!(!router.drain_remote_writes(&mut cx));
    assert_eq!(
        router
            .outgoing
            .writes
            .iter()
            .map(|packet| packet.buf.as_slice().as_ptr())
            .collect::<Vec<_>>(),
        pointers
    );
    assert!(!router.drain_remote_writes(&mut cx));
    state
}
fn drain(router: &mut UdpRouter<'_>, state: &RemoteState) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.poll_read_server(&mut cx);
    assert_eq!(router.outgoing.writes.len(), 5);
    assert!(!router.drain_remote_writes(&mut cx));
    state.blocked.store(false, Ordering::SeqCst);
    assert!(router.drain_remote_writes(&mut cx));
    assert_eq!(
        *state.writes.lock().unwrap(),
        vec![vec![], vec![1], vec![2], vec![3], vec![9]]
    );
    assert_eq!(router.startup.written, 4);
    assert_eq!(router.startup.slots.snapshot().active, 0);
    assert_eq!(router.startup.bytes.snapshot().active, 0);
}
fn restore(router: &mut UdpRouter<'_>, held: Vec<Box<[u8]>>) {
    for buffer in held {
        router.outgoing.pool.release(buffer);
    }
    assert_eq!(router.outgoing.pool.buffers.len(), REMOTE_WRITE_POOL_SIZE);
    assert!(
        router
            .outgoing
            .pool
            .buffers
            .iter()
            .all(|buffer| buffer.len() == MAX_UDP_PACKET_SIZE)
    );
}
#[tokio::test]
async fn startup_burst_survives_pool_exhaustion_and_keeps_owned_and_pooled_order() {
    let source = PacketSource::default();
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = test_router(&mut server);
    let pointers = fill(&mut router, &source, &destination);
    let mut held = exhaust(&mut router);
    let state = blocked(&mut router, &pointers);
    router.outgoing.pool.release(held.pop().unwrap());
    queue(&source, &destination, &[9]);
    drain(&mut router, &state);
    restore(&mut router, held);
}

fn check_limits(router: &mut UdpRouter<'_>) {
    let mut packets = Vec::new();
    for _ in 0..MAX_STARTUP_PACKETS {
        packets.push(router.retain_startup_packet(b"").unwrap());
    }
    assert!(router.retain_startup_packet(b"").is_none());
    assert_eq!(router.startup.slots.snapshot().rejected, 1);
    drop(packets);
    let packet = router
        .retain_startup_packet(&vec![0; MAX_STARTUP_BYTES])
        .unwrap();
    assert!(router.retain_startup_packet(b"x").is_none());
    assert_eq!(router.startup.slots.snapshot().active, 1);
    assert_eq!(router.startup.bytes.snapshot().rejected, 1);
    drop(packet);
}
#[tokio::test]
async fn startup_packet_and_byte_budgets_cover_active_backlogs_and_drop() {
    let mut server = ServerStream::Targeted(Box::new(PacketSource::default()));
    let mut router = test_router(&mut server);
    check_limits(&mut router);
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    seed_pending(&mut router, LookupKey::Destination(destination), b"owned");
    let bytes = router.startup.bytes.clone();
    let slots = router.startup.slots.clone();
    finish_setup(&mut router, Arc::new(RemoteState::default()));
    assert_eq!(bytes.snapshot().active, 5);
    drop(router);
    assert_eq!(bytes.snapshot().active, 0);
    assert_eq!(slots.snapshot().active, 0);
}

fn fail_setup(router: &mut UdpRouter<'_>) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.startup.pending[0].future =
        Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) });
    router.poll_pending_create(&mut cx, 0);
}
fn fail_write(router: &mut UdpRouter<'_>) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let state = Arc::new(RemoteState::default());
    state.fail_write.store(true, Ordering::SeqCst);
    finish_setup(router, state);
    router.drain_remote_writes(&mut cx);
    router.retire_session(0, SessionEnd::Cancelled);
}
fn close(router: &mut UdpRouter<'_>, source: &PacketSource) {
    source.closed.lock().unwrap().push_back(1);
    router.drain_closed_server_sessions();
}
fn check_released(router: &UdpRouter<'_>) {
    assert_eq!(router.startup.slots.snapshot().active, 0);
    assert_eq!(router.startup.bytes.snapshot().active, 0);
    assert_eq!(router.startup.written, 0);
    assert!(router.startup.pending.is_empty());
    assert!(router.outgoing.writes.is_empty());
    let SessionLookup::BySessionId(lookup) = &router.session_lookup else {
        unreachable!()
    };
    assert!(lookup.is_empty());
}
#[tokio::test]
async fn startup_setup_failure_write_error_and_session_close_release_owners() {
    for outcome in ["setup", "write", "close", "active_close"] {
        let source = PacketSource::default();
        let mut server = ServerStream::Session(Box::new(source.clone()));
        let mut router = test_router(&mut server);
        seed_pending(&mut router, LookupKey::SessionId(1), b"first");
        let second = router.retain_startup_packet(b"second").unwrap();
        router.startup.pending[0].packets.push(second);
        match outcome {
            "setup" => fail_setup(&mut router),
            "write" => fail_write(&mut router),
            "close" => close(&mut router, &source),
            "active_close" => {
                finish_setup(&mut router, Arc::new(RemoteState::default()));
                close(&mut router, &source);
            }
            _ => unreachable!(),
        }
        check_released(&router);
    }
}
fn reject_unfunded(router: &mut UdpRouter<'_>, destination: &NetLocation) {
    router.startup.bytes = Arc::new(crate::resources::Budget::new(Some(0)));
    start(router, destination, 0, b"cannot fit");
    assert!(router.startup.pending.is_empty());
    let SessionLookup::ByDestination(lookup) = &router.session_lookup else {
        unreachable!()
    };
    assert!(lookup.is_empty());
    assert_eq!(router.startup.slots.snapshot().active, 0);
}
#[tokio::test(start_paused = true)]
async fn startup_admission_precedes_setup_and_timeout_releases_the_burst() {
    let source = PacketSource::default();
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = stalled(&mut server);
    let destination = NetLocation::from_str("delayed.invalid:53", None).unwrap();
    for i in 0..5 {
        queue(&source, &destination, &[i]);
    }
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.poll_read_server(&mut cx);
    assert_eq!(router.startup.pending.len(), 1);
    assert_eq!(router.startup.pending[0].packets.len(), 4);
    assert_eq!(router.startup.queue_drops, 1);
    tokio::time::advance(SESSION_SETUP_TIMEOUT).await;
    router.poll_pending_creates(&mut cx);
    assert!(router.startup.pending.is_empty());
    assert_eq!(router.startup.slots.snapshot().active, 0);
    assert_eq!(router.startup.bytes.snapshot().active, 0);
    reject_unfunded(&mut router, &destination);
}
#[tokio::test(start_paused = true)]
async fn session_expiry_releases_an_active_startup_backlog() {
    let mut server = ServerStream::Targeted(Box::new(PacketSource::default()));
    let mut router = test_router(&mut server);
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    seed_pending(
        &mut router,
        LookupKey::Destination(destination),
        b"retained",
    );
    finish_setup(&mut router, Arc::new(RemoteState::default()));
    tokio::time::advance(Duration::from_secs(SESSION_TIMEOUT_SECS)).await;
    router.process_expired(&mut Context::from_waker(futures::task::noop_waker_ref()));
    assert!(router.outgoing.writes.is_empty());
    assert_eq!(router.startup.slots.snapshot().active, 0);
    assert_eq!(router.startup.bytes.snapshot().active, 0);
}
