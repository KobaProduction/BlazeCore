use super::*;
use blazecore_domain::anti_dpi::{
    ProtocolBranch, QuicRepeatBudget, UdpProfiles, UdpProtocolProfiles, UnmatchedProtocol,
};

fn failing_remote(failed_state: &Arc<RemoteState>) -> Box<dyn AsyncMessageStream> {
    let profiles = UdpProtocolProfiles::with_branches(
        Some(ProtocolBranch::Profile(QuicRepeatBudget::default())),
        Some(ProtocolBranch::Reject),
        UnmatchedProtocol::Pass,
    )
    .unwrap();
    failed_state.fail_write.store(true, Ordering::SeqCst);
    crate::anti_dpi::wrap_udp(
        Box::new(RecordingRemote {
            state: Arc::clone(failed_state),
        }),
        Some(UdpProfiles::ByProtocol(profiles)),
        None,
    )
}
fn block_sibling(router: &mut UdpRouter<'_>, sibling: &NetLocation) -> Arc<RemoteState> {
    let sibling_state = Arc::new(RemoteState::default());
    *sibling_state.reply.lock().unwrap() = Some(b"sibling reply".to_vec());
    seed_pending(router, LookupKey::Destination(sibling.clone()), b"sibling");
    finish_setup(router, Arc::clone(&sibling_state));
    pending(router);
    assert_retained(router, 0);
    sibling_state
}
fn install_failure(
    router: &mut UdpRouter<'_>,
    source: &PacketSource,
    destination: &NetLocation,
    queued: bool,
) -> Arc<RemoteState> {
    let failed_state = Arc::new(RemoteState::default());
    seed_pending(
        router,
        LookupKey::Destination(destination.clone()),
        b"first",
    );
    if queued {
        let next = router.retain_startup_packet(b"retained").unwrap();
        router.startup.pending[0].packets.push(next);
    } else {
        router.startup.pending[0].packets.clear();
        queue(source, destination, b"first");
    }
    finish_setup_with_remote(router, failing_remote(&failed_state));
    assert_eq!(router.resources.snapshot().streams.active, 2);
    failed_state
}
fn check_retirement(
    router: &UdpRouter<'_>,
    destination: &NetLocation,
    sibling: &NetLocation,
    queued: bool,
) {
    assert_eq!(
        router.resources.snapshot().streams.active,
        1,
        "queued={queued}"
    );
    let SessionLookup::ByDestination(lookup) = &router.session_lookup else {
        unreachable!()
    };
    assert!(!lookup.contains_key(destination), "queued={queued}");
    assert!(matches!(lookup.get(sibling), Some(KeyState::Active(0))));
    assert_eq!(router.lifecycle.expiry.len(), 1);
    assert!(router.lifecycle.shutdowns.is_empty());
    assert!(router.outgoing.writes.is_empty());
    assert_eq!(router.startup.slots.snapshot().active, 0);
    assert_eq!(router.startup.bytes.snapshot().active, 0);
}
#[tokio::test(start_paused = true)]
async fn terminal_udp_write_retires_route_despite_blocked_sibling_reply() {
    let sibling = NetLocation::from_str("127.0.0.1:54", None).unwrap();
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    for queued in [true, false] {
        let source = PacketSource::default();
        source.block_writes.store(true, Ordering::SeqCst);
        let mut server = ServerStream::Targeted(Box::new(source.clone()));
        let mut router = test_router(&mut server);
        let sibling_state = block_sibling(&mut router, &sibling);
        let failed_state = install_failure(&mut router, &source, &destination, queued);
        pending(&mut router);
        check_retirement(&router, &destination, &sibling, queued);
        assert_eq!(failed_state.write_polls.load(Ordering::SeqCst), 1);
        assert_eq!(failed_state.drops.load(Ordering::SeqCst), 1);
        assert_eq!(sibling_state.drops.load(Ordering::SeqCst), 0);
        assert_retained(&router, 0);
        let reply = &router.responses.queue[0];
        assert_eq!(reply.source, sibling);
        assert_eq!(&reply.buf[..reply.len], b"sibling reply");
    }
}

fn check_readable(router: &UdpRouter<'_>) {
    let directions = router.sessions[&0].remote_directions;
    assert!(directions.write_closed());
    assert!(!directions.read_closed());
    assert_eq!(router.responses.queue.len(), 1);
    let reply = &router.responses.queue[0];
    assert_eq!(&reply.buf[..reply.len], b"still readable");
}
#[tokio::test]
async fn ordinary_udp_write_error_keeps_read_side_available() {
    let source = PacketSource::default();
    source.block_writes.store(true, Ordering::SeqCst);
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = test_router(&mut server);
    let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let state = Arc::new(RemoteState::default());
    state.fail_write.store(true, Ordering::SeqCst);
    *state.reply.lock().unwrap() = Some(b"still readable".to_vec());
    seed_pending(&mut router, LookupKey::Destination(destination), b"first");
    finish_setup(&mut router, Arc::clone(&state));
    pending(&mut router);
    check_readable(&router);
    source.block_writes.store(false, Ordering::SeqCst);
    pending(&mut router);
    assert!(router.responses.queue.is_empty());
    assert_eq!(router.resources.snapshot().streams.active, 1);
    assert_eq!(state.drops.load(Ordering::SeqCst), 0);
}
