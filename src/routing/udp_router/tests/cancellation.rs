use super::*;
#[derive(Default)]
struct WakeFlag(AtomicBool);
impl futures::task::ArcWake for WakeFlag {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.store(true, Ordering::SeqCst);
    }
}

struct Opening {
    destination: NetLocation,
    registry: Arc<FlowRegistry>,
    state: Arc<RemoteState>,
}

fn sibling(router: &mut UdpRouter<'_>) -> Arc<RemoteState> {
    let sibling = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let sibling_state = Arc::new(RemoteState::default());
    seed_pending(router, LookupKey::Destination(sibling.clone()), b"sibling");
    finish_setup(router, sibling_state.clone());
    router.sessions.get_mut(&0).unwrap().in_server_write_queue = 1;
    let mut response = router.responses.pool.acquire().unwrap();
    response[..5].copy_from_slice(b"reply");
    router.responses.queue.push_back(PendingResponse {
        id: 0,
        buf: response,
        len: 5,
        source: sibling,
        session_id: 0,
        cancellation: None,
    });
    sibling_state
}

impl Opening {
    fn new() -> Self {
        let destination = NetLocation::from_str("192.0.2.1:53", None).unwrap();
        let registry = Arc::new(FlowRegistry::default());
        Self {
            destination,
            registry,
            state: Arc::default(),
        }
    }
    fn start(
        &self,
        router: &mut UdpRouter<'_>,
    ) -> tokio::sync::oneshot::Sender<io::Result<SessionCreateResult>> {
        seed_pending(
            router,
            LookupKey::Destination(self.destination.clone()),
            b"new",
        );
        let (ready, pending) = tokio::sync::oneshot::channel();
        router.startup.pending[0].future = Box::pin(async move { pending.await.unwrap() });
        ready
    }
    fn complete(
        &self,
        router: &UdpRouter<'_>,
        remote: Box<dyn AsyncMessageStream>,
    ) -> SessionCreateResult {
        SessionCreateResult {
            permit: router.resources.try_stream().unwrap(),
            remote,
            reply_identity: self.destination.clone(),
        }
    }
    fn exercise(&self, router: &mut UdpRouter<'_>, cancel_before_ready: bool) {
        let remote = tracked(register(&self.registry, &self.destination), &self.state);
        let ready = self.start(router);
        let wake = Arc::new(WakeFlag::default());
        let waker = futures::task::waker(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut *router).poll(&mut cx).is_pending());
        wake.0.store(false, Ordering::SeqCst);
        if cancel_before_ready {
            self.registry.cancel_all();
        }
        assert!(ready.send(Ok(self.complete(router, remote))).is_ok());
        assert!(wake.0.swap(false, Ordering::SeqCst));
        assert!(Pin::new(&mut *router).poll(&mut cx).is_pending());
        if !cancel_before_ready {
            assert_eq!(router.sessions.len(), 2);
            self.registry.cancel_all();
        }
        drain_wakes(router, &wake, &mut cx);
    }
    fn check(
        &self,
        router: &UdpRouter<'_>,
        sibling_state: &RemoteState,
        cancel_before_ready: bool,
    ) {
        assert_eq!(
            router.sessions.len(),
            1,
            "cancel_before_ready={cancel_before_ready}"
        );
        assert!(self.registry.snapshot(0).connections.is_empty());
        assert_eq!(self.state.drops.load(Ordering::SeqCst), 1);
        assert_eq!(self.state.shutdown_polls.load(Ordering::SeqCst), 0);
        assert_eq!(sibling_state.drops.load(Ordering::SeqCst), 0);
        assert_eq!(router.lifecycle.expiry.len(), 1);
        self.check_lookup(router);
        assert_eq!(router.startup.slots.snapshot().active, 0);
        assert_eq!(router.startup.bytes.snapshot().active, 0);
        assert_retained(router, 0);
        assert_eq!(&router.responses.queue[0].buf[..5], b"reply");
    }
    fn check_lookup(&self, router: &UdpRouter<'_>) {
        let SessionLookup::ByDestination(lookup) = &router.session_lookup else {
            panic!()
        };
        assert!(!lookup.contains_key(&self.destination));
    }
}
fn drain_wakes(router: &mut UdpRouter<'_>, wake: &WakeFlag, cx: &mut Context<'_>) {
    for _ in 0..8 {
        if !wake.0.swap(false, Ordering::SeqCst) {
            break;
        }
        assert!(Pin::new(&mut *router).poll(cx).is_pending());
    }
}
#[tokio::test(start_paused = true)]
async fn new_session_cancellation_wakes_behind_a_blocked_sibling_response() {
    for cancel_before_ready in [true, false] {
        let started = tokio::time::Instant::now();
        let source = PacketSource::default();
        source.block_writes.store(true, Ordering::SeqCst);
        let mut server = ServerStream::Targeted(Box::new(source));
        let mut router = test_router(&mut server);
        let existing = sibling(&mut router);
        let opening = Opening::new();
        opening.exercise(&mut router, cancel_before_ready);
        opening.check(&router, &existing, cancel_before_ready);
        assert_eq!(tokio::time::Instant::now(), started);
    }
}

struct Pair {
    destination: NetLocation,
    sibling: NetLocation,
    registry: Arc<FlowRegistry>,
    state: Arc<RemoteState>,
    sibling_state: Arc<RemoteState>,
}
#[derive(Clone, Copy)]
enum End {
    Cancel,
    RetireAndCancel,
    Retire,
}
impl Pair {
    fn new() -> Self {
        let destination = NetLocation::from_str("127.0.0.1:53", None).unwrap();
        let sibling = NetLocation::from_str("127.0.0.1:54", None).unwrap();
        Self {
            destination,
            sibling,
            registry: Arc::default(),
            state: Arc::default(),
            sibling_state: Arc::default(),
        }
    }
    fn queue_reply(&self, router: &mut UdpRouter<'_>, source: &PacketSource) -> String {
        let guard = register(&self.registry, &self.destination);
        let id = guard.entry.id.clone();
        *self.state.reply.lock().unwrap() = Some(b"accepted first".to_vec());
        seed_pending(
            router,
            LookupKey::Destination(self.destination.clone()),
            b"first",
        );
        finish_setup_with_remote(router, tracked(guard, &self.state));
        pending(router);
        assert!(router.responses.queue.is_empty());
        source.block_writes.store(true, Ordering::SeqCst);
        *self.state.reply.lock().unwrap() = Some(b"queued".to_vec());
        pending(router);
        assert_retained(router, 0);
        id
    }
    fn retire(&self, router: &mut UdpRouter<'_>, end: End, id: &str) {
        *self.sibling_state.reply.lock().unwrap() = Some(b"sibling reply".to_vec());
        seed_pending(
            router,
            LookupKey::Destination(self.sibling.clone()),
            b"sibling",
        );
        finish_setup(router, self.sibling_state.clone());
        if !matches!(end, End::Cancel) {
            // A normally retired transport can still drain a queued reply unless cancelled.
            router.retire_session(0, SessionEnd::TransportClosed);
            assert_eq!(router.lifecycle.shutdowns.len(), 1);
        }
        assert_eq!(router.resources.snapshot().streams.active, 2);
        assert_eq!(router.responses.queue.len(), 1);
        if !matches!(end, End::Retire) {
            self.registry.cancel(id);
        }
        pending(router);
    }

    fn check(&self, router: &UdpRouter<'_>, cancel: bool) {
        assert_eq!(
            router.resources.snapshot().streams.active,
            if cancel { 1 } else { 2 }
        );
        assert_eq!(router.lifecycle.shutdowns.len(), usize::from(!cancel));
        assert_eq!(self.state.drops.load(Ordering::SeqCst), usize::from(cancel));
        assert_eq!(self.sibling_state.drops.load(Ordering::SeqCst), 0);
        assert!(!router.sessions.contains_key(&0));
        self.check_lookup(router);
        assert_retained(router, if cancel { 1 } else { 0 });
        assert_eq!(
            router.responses.pool.created_count - router.responses.pool.buffers.len(),
            1
        );
    }
    fn check_lookup(&self, router: &UdpRouter<'_>) {
        let SessionLookup::ByDestination(lookup) = &router.session_lookup else {
            unreachable!()
        };
        assert!(!lookup.contains_key(&self.destination));
        assert!(matches!(
            lookup.get(&self.sibling),
            Some(KeyState::Active(1))
        ));
    }
    fn check_writes(&self, writes: &[ResponseWrite], polls_before_cancel: usize, cancel: bool) {
        if cancel {
            assert!(
                writes[polls_before_cancel..]
                    .iter()
                    .all(|write| write.source != self.destination)
            );
        }
        let completed: Vec<_> = writes
            .iter()
            .filter(|write| write.accepted)
            .map(|write| (&write.source, write.payload.as_slice()))
            .collect();
        let mut expected = vec![(&self.destination, b"accepted first".as_slice())];
        if !cancel {
            expected.push((&self.destination, b"queued"));
        }
        expected.push((&self.sibling, b"sibling reply"));
        assert_eq!(completed, expected);
    }

    fn exercise(&self, end: End) {
        let cancel = !matches!(end, End::Retire);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let source = PacketSource {
            recorded_responses: Some(Arc::clone(&writes)),
            ..Default::default()
        };
        let mut server = ServerStream::Targeted(Box::new(source.clone()));
        let mut router = test_router(&mut server);
        let id = self.queue_reply(&mut router, &source);
        let polls_before_cancel = writes.lock().unwrap().len();
        self.retire(&mut router, end, &id);
        self.check(&router, cancel);
        unblock(&mut router, &source);
        self.check_writes(&writes.lock().unwrap(), polls_before_cancel, cancel);
    }
}
fn unblock(router: &mut UdpRouter<'_>, source: &PacketSource) {
    source.block_writes.store(false, Ordering::SeqCst);
    pending(router);
    assert!(router.responses.queue.is_empty());
    assert_eq!(
        router.responses.pool.buffers.len(),
        router.responses.pool.created_count
    );
    assert_eq!(router.sessions[&1].in_server_write_queue, 0);
}
#[tokio::test(start_paused = true)]
async fn cancelled_udp_reply_is_not_repolled_after_server_backpressure() {
    for end in [End::Cancel, End::RetireAndCancel, End::Retire] {
        Pair::new().exercise(end);
    }
}
