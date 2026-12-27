use super::*;
#[tokio::test]
async fn default_session_admission_does_not_evict_at_the_old_limit() {
    let mut manager = Stack::default().manager;
    for port in 10000..10300 {
        manager.create_session(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    assert_eq!(manager.sessions.len(), 300);
    assert!(
        manager
            .sessions
            .contains(&SocketAddr::from(([127, 0, 0, 1], 10000)))
    );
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
    let weak = Arc::downgrade(&marker);
    let make_session = |marker| {
        let (tx, _rx) = mpsc::channel(1);
        Session {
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
    sessions.push(1, make_session(marker));
    tokio::task::yield_now().await;
    sessions.push(2, make_session(Arc::new(())));
    tokio::task::yield_now().await;
    assert_eq!(weak.strong_count(), 0);
}
