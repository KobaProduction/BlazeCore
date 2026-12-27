use super::*;
async fn status(state: &Arc<State>, method: &str, path: &str, data: &[u8], expected: StatusCode) {
    assert_eq!(request(state, method, path, data).await.status(), expected);
}
pub(super) async fn reorder() {
    let state = service();
    status(&state, "POST", "a/1", b"second", StatusCode::OK).await;
    status(&state, "POST", "a/1", b"second", StatusCode::OK).await;
    status(&state, "POST", "a/1", b"different", StatusCode::CONFLICT).await;
    status(&state, "POST", "a/0", b"first", StatusCode::OK).await;
    let response = request(&state, "GET", "a", b"").await;
    assert_eq!(response.status(), StatusCode::OK);
    status(&state, "GET", "a", b"", StatusCode::CONFLICT).await;
    let mut body = response.into_body();
    check_body(&mut body).await;
    status(&state, "POST", "a/2", b"", StatusCode::OK).await;
    let frame = tokio::time::timeout(Duration::from_millis(10), body.frame()).await;
    assert!(frame.is_err());
    drop(body);
    status(&state, "GET", "a", b"", StatusCode::CONFLICT).await;
    state.close("a");
    status(&state, "GET", "a", b"", StatusCode::CONFLICT).await;
}
async fn check_body(body: &mut Body) {
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while data.len() < 11 {
            data.extend(body.frame().await.unwrap().unwrap().into_data().unwrap());
        }
    })
    .await
    .unwrap();
    assert_eq!(data, b"firstsecond");
}
pub(super) async fn orphan() {
    let state = service();
    status(&state, "POST", "a/1", b"queued", StatusCode::OK).await;
    status(&state, "POST", "b/1", b"queued", StatusCode::OK).await;
    status(&state, "GET", "c", b"", StatusCode::SERVICE_UNAVAILABLE).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    state.reap();
    tokio::task::yield_now().await;
    assert_eq!(state.sessions.lock().len(), 2);
    status(&state, "POST", "a/0", b"late", StatusCode::CONFLICT).await;
    assert_eq!(state.admission.snapshot().active, 0);
    status(&state, "GET", "c", b"", StatusCode::OK).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    state.reap();
    tokio::task::yield_now().await;
    assert!(state.sessions.lock().is_empty());
}

pub(super) async fn closed() {
    let state = service();
    for index in 0..10 {
        let response = request(&state, "GET", &format!("session-{index}"), b"").await;
        assert_eq!(response.status(), StatusCode::OK);
        drop(response);
        tokio::task::yield_now().await;
        assert_eq!(state.admission.snapshot().active, 0);
        assert!(state.sessions.lock().len() <= state.config.limits.max_sessions.unwrap());
    }
    status(&state, "GET", "session-9", b"", StatusCode::CONFLICT).await;
}

pub(super) async fn claims() {
    for close in [false, true] {
        let state = service();
        let session = state.session("a").unwrap();
        if close {
            state.close("a");
        } else {
            session.cancel.cancel();
        }
        check_claims(&session, close);
    }
}
fn check_claims(session: &Arc<Session>, close: bool) {
    assert!(matches!(
        session.claim_download(),
        Err(StatusCode::CONFLICT)
    ));
    assert!(matches!(
        session.claim_stream_upload(),
        Err(StatusCode::CONFLICT)
    ));
    let inner = session.state.lock();
    assert!(!inner.downloaded);
    assert!(inner.upload == Upload::Unclaimed);
    assert_eq!(inner.reader.is_some(), !close);
    assert_eq!(inner.writer.is_some(), !close);
    assert_eq!(inner.permit.is_some(), !close);
}
pub(super) async fn guard() {
    for expire in [false, true] {
        let state = service();
        let response = request(&state, "GET", "a", b"").await;
        assert_eq!(response.status(), StatusCode::OK);
        state.close("a");
        if expire {
            tokio::time::advance(Duration::from_secs(31)).await;
            state.reap();
        } else {
            evict(&state).await;
        }
        let replacement = state.session("a").unwrap();
        drop(response);
        tokio::task::yield_now().await;
        assert!(!replacement.cancel.is_cancelled());
        assert!(Arc::ptr_eq(&state.session("a").unwrap(), &replacement));
        assert_eq!(state.admission.snapshot().active, 1);
    }
}
async fn evict(state: &Arc<State>) {
    for id in ["b", "c"] {
        tokio::time::advance(Duration::from_secs(1)).await;
        state.session(id).unwrap();
        state.close(id);
    }
}
fn assert_packet_released(old: &Session) {
    assert!(old.state.lock().pending.is_empty());
    assert!(old.state.lock().receiving.is_empty());
    assert!(old.state.lock().reserved.is_empty());
    assert_eq!(old.packet_requests.snapshot().active, 0);
}
pub(super) async fn old_packet() {
    let state = service();
    let old = state.session("a").unwrap();
    let request = Request::post("http://localhost/t/a/1").body(()).unwrap();
    let (mut writer, mut reader) = pipe(state.new_memory());
    writer.write_all(b"partial").await.unwrap();
    let admission = PacketRequest::new(old.clone(), 1).unwrap();
    let mut packet = Box::pin(state.packet_body(&request, &mut reader, admission));
    assert!(futures::poll!(&mut packet).is_pending());
    state.close("a");
    writer.shutdown().await.unwrap();
    assert!(matches!(packet.await, Err(StatusCode::SERVICE_UNAVAILABLE)));
    assert_packet_released(&old);
    evict(&state).await;
    let replacement = state.session("a").unwrap();
    state.close_session("a", &old);
    assert!(!replacement.cancel.is_cancelled());
    assert!(Arc::ptr_eq(&state.session("a").unwrap(), &replacement));
}

pub(super) async fn conflicts() {
    let state = service();
    status(&state, "POST", "a/1", b"x", StatusCode::OK).await;
    status(&state, "POST", "a/2", b"x", StatusCode::SERVICE_UNAVAILABLE).await;
    status(&state, "GET", "a", b"", StatusCode::CONFLICT).await;
    let too_large = StatusCode::PAYLOAD_TOO_LARGE;
    status(&state, "POST", "b/0", &[0; 17], too_large).await;
    status(&state, "GET", "b", b"", StatusCode::CONFLICT).await;
    let state = service();
    let response = request(&state, "POST", "a", b"payload").await;
    assert_eq!(response.status(), StatusCode::OK);
    status(&state, "POST", "a", b"", StatusCode::CONFLICT).await;
    status(&state, "POST", "a/0", b"x", StatusCode::CONFLICT).await;
    status(&state, "POST", "a/0", &[0; 17], StatusCode::CONFLICT).await;
    assert!(!state.session("a").unwrap().cancel.is_cancelled());
}

pub(super) async fn length() {
    let state = service();
    let request = Request::post("http://localhost/t/a/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", "17")
        .body(())
        .unwrap();
    let (_writer, reader) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    let response = tokio::time::timeout(Duration::from_millis(100), state.handle(request, reader))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

pub(super) async fn pressure() {
    let state = limited();
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    fill(&state).await;
    let mut blocked = Box::pin(request(&state, "POST", "a/4", b"abcdefgh"));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut blocked)
            .await
            .is_err()
    );
    reader.read_exact(&mut [0; 8]).await.unwrap();
    assert_eq!(blocked.await.status(), StatusCode::OK);
    assert!(!session.cancel.is_cancelled());
}
fn limited() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .limits
        .max_session_buffered_bytes = Some(32);
    state
}
async fn fill(state: &Arc<State>) {
    for sequence in 0..4 {
        assert_eq!(
            request(state, "POST", &format!("a/{sequence}"), b"12345678")
                .await
                .status(),
            StatusCode::OK
        );
    }
}
pub(super) async fn missing() {
    let state = limited();
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    fill(&state).await;
    let mut later = Box::pin(request(&state, "POST", "a/5", b"abcdefgh"));
    assert!(futures::poll!(&mut later).is_pending());
    let mut next = Box::pin(request(&state, "POST", "a/4", b"ABCDEFGH"));
    assert!(futures::poll!(&mut next).is_pending());
    let mut received = [0; 48];
    tokio::time::timeout(Duration::from_secs(1), async {
        let (later, next, read) = tokio::join!(later, next, reader.read_exact(&mut received));
        read.unwrap();
        assert_eq!(later.status(), StatusCode::OK);
        assert_eq!(next.status(), StatusCode::OK);
    })
    .await
    .unwrap();
    assert_eq!(&received[32..], b"ABCDEFGHabcdefgh");
}

pub(super) async fn queue() {
    let state = service();
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    fill(&state).await;
    let mut requests = blocked(&state).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        reader.read_exact(&mut [0; 88]).await.unwrap();
        while let Some(response) = requests.join_next().await {
            assert_eq!(response.unwrap(), StatusCode::OK);
        }
    })
    .await
    .unwrap();
}
fn assert_backpressure(requests: &mut tokio::task::JoinSet<StatusCode>) {
    while let Some(result) = requests.try_join_next() {
        assert_eq!(result.unwrap(), StatusCode::OK);
    }
    assert!(
        !requests.is_empty(),
        "full queues must backpressure, not reject"
    );
}
async fn blocked(state: &Arc<State>) -> tokio::task::JoinSet<StatusCode> {
    let mut requests = tokio::task::JoinSet::new();
    for sequence in 4..11 {
        let state = state.clone();
        requests.spawn(async move {
            request(&state, "POST", &format!("a/{sequence}"), b"abcdefgh")
                .await
                .status()
        });
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_backpressure(&mut requests);
    requests
}
