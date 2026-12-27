use super::*;
#[tokio::test]
async fn empty_router_finishes_on_peer_eof() {
    let (stream, peer) = tokio::io::duplex(1024);
    drop(peer);
    let mut server =
        ServerStream::Targeted(Box::new(crate::uot::UotV1ServerStream::new_uot(stream)));
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    tokio::time::timeout(
        Duration::from_secs(1),
        router_fixture(&mut server, selector, resolver, false),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn eof_drains_accepted_setup_but_not_forever() {
    let (stream, _peer) = tokio::io::duplex(1024);
    let mut server =
        ServerStream::Targeted(Box::new(crate::uot::UotV1ServerStream::new_uot(stream)));
    let mut router = test_router(&mut server);
    let destination = NetLocation::from_str("127.0.0.1:12345", None).unwrap();
    let state = Arc::new(RemoteState::default());
    accepted(&mut router, destination, state.clone());
    router.set_server_read_eof();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut router).poll(&mut cx).is_pending());
    assert_eq!(*state.writes.lock().unwrap(), vec![b"accepted".to_vec()]);
    tokio::time::advance(EOF_DRAIN_TIMEOUT).await;
    assert!(matches!(
        Pin::new(&mut router).poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
fn accepted(router: &mut UdpRouter<'_>, destination: NetLocation, state: Arc<RemoteState>) {
    seed_pending(
        router,
        LookupKey::Destination(destination.clone()),
        b"accepted",
    );
    let permit = router.resources.try_stream().unwrap();
    let pending = &mut router.startup.pending[0];
    pending.session_id = 0;
    pending.future = Box::pin(async move {
        Ok(SessionCreateResult {
            permit,
            remote: Box::new(RecordingRemote { state }),
            reply_identity: destination,
        })
    });
}
fn expiring(router: &mut UdpRouter<'_>, registry: &Arc<FlowRegistry>, state: &Arc<RemoteState>) {
    let destination = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let remote = tracked(register(registry, &destination), state);
    let mut session = RoutingSession::new(
        destination.clone(),
        0,
        destination.clone(),
        LookupKey::Destination(destination.clone()),
        remote,
    );
    session.expiry_key = Some(router.lifecycle.expiry.insert(0, Duration::from_secs(1)));
    router.sessions.insert(0, session);
    let SessionLookup::ByDestination(lookup) = &mut router.session_lookup else {
        unreachable!()
    };
    lookup.insert(destination, KeyState::Active(0));
}
#[tokio::test(start_paused = true)]
async fn cancelled_expired_session_drops_blocked_shutdown() {
    let registry = Arc::new(FlowRegistry::default());
    let (stream, _peer) = tokio::io::duplex(1024);
    let mut server =
        ServerStream::Targeted(Box::new(crate::uot::UotV1ServerStream::new_uot(stream)));
    let mut router = test_router(&mut server);
    let state = Arc::new(RemoteState::default());
    expiring(&mut router, &registry, &state);
    tokio::time::advance(Duration::from_secs(1)).await;
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    router.process_expired(&mut cx);
    router.drain_remote_shutdowns(&mut cx);
    assert_eq!(router.lifecycle.shutdowns.len(), 1);
    assert_eq!(registry.snapshot(0).connections.len(), 1);
    assert!(state.shutdown_polls.load(Ordering::SeqCst) > 0);
    registry.cancel_all();
    router.drain_remote_shutdowns(&mut cx);
    assert!(router.lifecycle.shutdowns.is_empty());
    assert!(registry.snapshot(0).connections.is_empty());
    assert_eq!(state.drops.load(Ordering::SeqCst), 1);
}
#[tokio::test(start_paused = true)]
async fn pending_shutdowns_are_bounded_and_expire() {
    let (stream, _peer) = tokio::io::duplex(1024);
    let mut server =
        ServerStream::Targeted(Box::new(crate::uot::UotV1ServerStream::new_uot(stream)));
    let mut router = test_router(&mut server);
    let state = Arc::new(RemoteState::default());
    overflow_shutdown_queue(&mut router, &state);
    assert_eq!(router.lifecycle.shutdowns.len(), MAX_PENDING_SHUTDOWNS);
    assert_eq!(state.drops.load(Ordering::SeqCst), 3);
    tokio::time::advance(SHUTDOWN_TIMEOUT).await;
    let waker = noop_waker();
    router.drain_remote_shutdowns(&mut Context::from_waker(&waker));
    assert!(router.lifecycle.shutdowns.is_empty());
    assert_eq!(
        state.drops.load(Ordering::SeqCst),
        MAX_PENDING_SHUTDOWNS + 3
    );
}
fn overflow_shutdown_queue(router: &mut UdpRouter<'_>, state: &Arc<RemoteState>) {
    for _ in 0..MAX_PENDING_SHUTDOWNS + 3 {
        router.queue_shutdown(
            Box::new(RecordingRemote {
                state: state.clone(),
            }),
            None,
        );
    }
}
