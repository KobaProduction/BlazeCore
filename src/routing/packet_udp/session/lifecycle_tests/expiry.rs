use super::*;
#[tokio::test]
async fn default_session_admission_does_not_evict_at_the_old_limit() {
    let mut manager = Stack::default().manager;
    for port in 10000..10300 {
        manager.create_session(SocketAddr::from(([127, 0, 0, 1], port)), Default::default());
    }
    assert_eq!(manager.sessions.len(), 300);
    assert!(
        manager
            .sessions
            .contains(&SocketAddr::from(([127, 0, 0, 1], 10000)))
    );
}

#[tokio::test]
async fn replaced_peer_with_same_labels_gets_a_new_udp_session() {
    let mut manager = Stack::default().manager;
    let addr = "10.0.0.2:1234".parse().unwrap();
    let first = PeerBinding(Some(Arc::default()));
    manager.ensure_session(addr, &first);
    let original = manager.sessions.peek(&addr).unwrap().tx.clone();
    manager.ensure_session(addr, &first);
    assert!(original.same_channel(&manager.sessions.peek(&addr).unwrap().tx));
    let rotated = PeerBinding(Some(Arc::default()));
    manager.ensure_session(addr, &rotated);
    let session = manager.sessions.peek(&addr).unwrap();
    assert!(!original.same_channel(&session.tx));
    assert!(session.peer.same_peer(&rotated));
}

fn binding(id: &str) -> PeerBinding {
    let mut lease = crate::ip_stack::packet::PeerLease::default();
    lease.dimensions.peer_id = Some(id.to_owned());
    PeerBinding(Some(Arc::new(lease)))
}

fn bound_reply(peer: &PeerBinding) -> DestinationResponse {
    let mut reply = response(b"delayed");
    reply.message.0.peer = peer.clone();
    reply
}

#[tokio::test(start_paused = true)]
async fn delayed_replies_do_not_follow_a_reassigned_udp_address() {
    let mut stack = Stack::default();
    let manager = &mut stack.manager;
    let addr = endpoints().peer;
    let old = binding("old");
    manager.ensure_session(addr, &old);
    manager.write_response(bound_reply(&old)).await.unwrap();
    let queued = manager.destination_tasks.responses.clone();
    queued.send(bound_reply(&old)).await.unwrap();
    old.0.as_ref().unwrap().retired.cancel();
    let pending = manager.response_rx.recv().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), manager.write_response(pending))
        .await
        .unwrap()
        .unwrap();
    let emitted = stack.output.try_recv().unwrap();
    assert!(emitted.peer.same_peer(&old) && emitted.peer.retired());
    after_reassignment(&mut stack, old).await;
}

async fn after_reassignment(stack: &mut Stack, old: PeerBinding) {
    let manager = &mut stack.manager;
    let new = binding("new");
    let addr = endpoints().peer;
    manager.ensure_session(addr, &new);
    let started = manager.sessions.peek(&addr).unwrap().last_active;
    tokio::time::advance(Duration::from_secs(1)).await;
    manager.write_response(bound_reply(&old)).await.unwrap();
    assert!(stack.output.is_empty());
    assert_eq!(manager.sessions.peek(&addr).unwrap().last_active, started);
    manager.write_response(bound_reply(&new)).await.unwrap();
    let current = stack.output.try_recv().unwrap();
    assert!(current.peer.same_peer(&new) && !current.peer.retired());
}

#[test]
fn session_limit_does_not_preallocate_entries() {
    let limits = PacketResourceLimits {
        max_udp_sessions: Some(usize::MAX),
        ..Default::default()
    };
    limits.validate().unwrap();
    let manager = Stack::new(limits).manager;
    assert!(manager.sessions.is_empty());
    assert_eq!(manager.sessions.cap().get(), usize::MAX);
}

fn stalled(manager: &mut PacketUdpManager) -> tokio::sync::oneshot::Receiver<()> {
    let (tx, _rx) = mpsc::channel(1);
    let (alive, closed) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    });
    let local = "10.0.0.2:1234".parse().unwrap();
    manager.sessions.push(
        local,
        Session {
            peer: Default::default(),
            tx,
            backlog: Arc::new(Semaphore::new(1)),
            handle,
            last_active: Instant::now(),
        },
    );
    closed
}
#[tokio::test(start_paused = true)]
async fn reply_only_sessions_expire_only_after_inactivity() {
    let mut stack = Stack::default();
    let mut closed = stalled(&mut stack.manager);
    let responses = stack.manager.destination_tasks.responses.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(stack.manager.run());
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(30)).await;
        responses.send(response(b"")).await.unwrap();
        stack.output.recv().await.unwrap();
        assert!(matches!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }
    assert_expired(closed).await;
    tasks.shutdown().await;
}
async fn assert_expired(closed: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::advance(SESSION_TIMEOUT + Duration::from_secs(31)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .is_err()
    );
}
#[tokio::test]
async fn lru_eviction_aborts_stalled_session() {
    let marker = Arc::new(());
    let make_session = |marker| {
        let (tx, _rx) = mpsc::channel(1);
        Session {
            peer: Default::default(),
            tx,
            backlog: Arc::new(Semaphore::new(1)),
            handle: tokio::spawn(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            }),
            last_active: Instant::now(),
        }
    };
    let mut sessions = LruCache::new(NonZeroUsize::new(1).unwrap());
    sessions.push(1, make_session(marker.clone()));
    tokio::task::yield_now().await;
    sessions.push(2, make_session(Arc::new(())));
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&marker), 1);
}
