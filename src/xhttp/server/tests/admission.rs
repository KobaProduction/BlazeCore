use super::*;
pub(super) async fn unlimited() {
    let state = service_with_limits(XhttpLimits::default());
    for id in 0..1025 {
        state.session(&id.to_string()).unwrap();
    }
    assert_eq!(state.admission.snapshot().active, 1025);
    assert_eq!(state.pending.snapshot().active, 1025);
    check_memory(&state);
    tokio::time::advance(Duration::from_secs(31)).await;
    state.reap();
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.pending.snapshot().active, 0);
    tokio::time::advance(Duration::from_secs(31)).await;
    state.reap();
    assert!(state.sessions.lock().is_empty());
}
fn check_memory(state: &State) {
    let requests = state.requests.acquire(4097).unwrap();
    let bytes = state.memory.acquire(64 * 1024 * 1024 + 1).unwrap();
    let session = state.session("0").unwrap();
    let session_bytes = session
        .memory
        .reserve_packet(4 * 1024 * 1024 + 1, 0)
        .unwrap();
    let packets: Vec<_> = (0..129)
        .map(|_| PacketRequest::new(session.clone(), 1).unwrap())
        .collect();
    assert_eq!(session.packet_requests.snapshot().active, 129);
    drop((requests, bytes, session_bytes, packets));
    assert_eq!(state.requests.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
    assert_eq!(session.packet_requests.snapshot().active, 0);
}
pub(super) async fn independent() {
    for pending in [false, true] {
        let state = service_with_limits(XhttpLimits {
            max_sessions: (!pending).then_some(2),
            max_pending_sessions: pending.then_some(2),
            ..XhttpLimits::default()
        });
        independent_cap(state, pending);
    }
}
fn independent_cap(state: Arc<State>, pending: bool) {
    let first = state.session("a").unwrap();
    state.session("b").unwrap();
    assert!(matches!(
        state.session("c"),
        Err(StatusCode::SERVICE_UNAVAILABLE)
    ));
    let (_reader, _permit) = first.claim_download().unwrap();
    if pending {
        state.session("c").unwrap();
    } else {
        assert!(matches!(
            state.session("c"),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        ));
        state.close("a");
        state.session("c").unwrap();
    }
}
pub(super) async fn pending() {
    let state = service_with_limits(XhttpLimits {
        max_sessions: Some(2),
        max_pending_sessions: Some(1),
        ..XhttpLimits::default()
    });
    let first = state.session("a").unwrap();
    assert!(state.session("b").is_err());
    assert_eq!(state.pending.snapshot().active, 1);
    assert_eq!(state.admission.snapshot().active, 1);
    let (_reader, _permit) = first.claim_download().unwrap();
    assert_eq!(state.pending.snapshot().active, 0);
    assert!(first.claim_download().is_err());
    check_pending(&state).await;
}
async fn check_pending(state: &State) {
    let second = state.session("b").unwrap();
    assert!(state.session("c").is_err());
    assert_eq!(state.pending.snapshot().active, 1);
    state.close("a");
    assert_eq!(state.pending.snapshot().active, 1);
    state.close("b");
    assert!(second.claim_download().is_err());
    assert_eq!(state.pending.snapshot().active, 0);
    state.session("c").unwrap();
    tokio::time::advance(Duration::from_secs(31)).await;
    state.reap();
    assert_eq!(state.pending.snapshot().active, 0);
    assert_eq!(state.admission.snapshot().active, 0);
    state.session("d").unwrap();
}

pub(super) async fn global() {
    let state = service_with_limits(XhttpLimits {
        max_requests: Some(4096),
        ..XhttpLimits::default()
    });
    let session = state.session("a").unwrap();
    let mut packets = Vec::new();
    for _ in 0..127 {
        packets.push(PacketRequest::new(session.clone(), 1).unwrap());
    }
    let rejected = PacketRequest::new(session.clone(), 1);
    assert!(matches!(rejected, Err(Rejection::Full)));
    packets.push(PacketRequest::new(session.clone(), 0).unwrap());
    let other = state.session("b").unwrap();
    let _other_packet = PacketRequest::new(other, 0).unwrap();
    drop(packets);
    assert_eq!(session.packet_requests.snapshot().active, 0);
    assert_eq!(session.head_request.snapshot().active, 0);
}

async fn deferred_packet(state: Arc<State>, sequence: u64, data: Vec<u8>) -> StatusCode {
    let request = Request::post(format!("http://localhost/t/a/{sequence}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", data.len())
        .body(())
        .unwrap();
    let (mut writer, mut reader) = pipe(state.new_memory());
    let ready = reader.defer();
    let pump = tokio::spawn(async move {
        if ready.await.is_ok() {
            let _ = writer.write_all(&data).await;
            let _ = writer.shutdown().await;
        }
    });
    let status = state.handle(request, reader).await.status();
    pump.abort();
    status
}
pub(super) async fn reordered() {
    let mut state = service_with_limits(XhttpLimits {
        max_buffered_bytes: Some(48),
        ..XhttpLimits::default()
    });
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .sc_max_buffered_posts = 4;
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    let mut posts = tokio::task::JoinSet::new();
    submit_reordered(&state, &session, &mut posts).await;
    verify_reordered(&mut reader, &mut posts).await;
    state.close("a");
    drop(reader);
    assert_eq!(state.memory.snapshot().active, 0);
}
type Posts = tokio::task::JoinSet<StatusCode>;
async fn submit_reordered(state: &Arc<State>, session: &Session, posts: &mut Posts) {
    for sequence in [1, 2, 3] {
        posts.spawn(deferred_packet(
            state.clone(),
            sequence,
            vec![sequence as u8; 16],
        ));
        wait_for_post(session, sequence).await;
    }
    posts.spawn(deferred_packet(state.clone(), 0, vec![0; 16]));
}
async fn wait_for_post(session: &Session, sequence: u64) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            {
                let state = session.state.lock();
                if state.receiving.contains_key(&sequence) || state.pending.contains_key(&sequence)
                {
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn verify_reordered(reader: &mut Reader, posts: &mut Posts) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut data = [0; 64];
        reader.read_exact(&mut data).await.unwrap();
        for (sequence, packet) in data.chunks(16).enumerate() {
            assert_eq!(packet, [sequence as u8; 16]);
        }
        while let Some(status) = posts.join_next().await {
            assert_eq!(status.unwrap(), StatusCode::OK);
        }
    })
    .await
    .expect("reordered uploads must progress under a global-only byte cap");
}
pub(super) async fn stall() {
    let mut state = service_with_limits(XhttpLimits {
        max_buffered_bytes: Some(8 * 1024 * 1024),
        ..XhttpLimits::default()
    });
    let config = &mut Arc::get_mut(&mut state).unwrap().config;
    config.sc_max_each_post_bytes = crate::config::xhttp::XhttpRange::Number(1_000_000);
    config.sc_max_buffered_posts = 30;
    let session = state.session("a").unwrap();
    let (mut reader, _permit) = session.claim_download().unwrap();
    let mut posts = tokio::task::JoinSet::new();
    submit_stalled(&state, &mut posts).await;
    resume(&mut reader, &mut posts).await;
    state.close("a");
    drop(reader);
    assert_eq!(state.memory.snapshot().active, 0);
}
async fn submit_stalled(state: &Arc<State>, posts: &mut Posts) {
    for sequence in 0..38 {
        posts.spawn(deferred_packet(
            state.clone(),
            sequence,
            vec![sequence as u8; 1_000_000],
        ));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
}
async fn resume(reader: &mut Reader, posts: &mut Posts) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut data = vec![0; 1_000_000];
        for sequence in 0..38 {
            reader.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|byte| *byte == sequence));
        }
        while let Some(status) = posts.join_next().await {
            assert_eq!(status.unwrap(), StatusCode::OK);
        }
    })
    .await
    .expect("uploads must resume under a global-only byte cap");
}
pub(super) async fn defaults() {
    let state = service_with_limits(XhttpLimits::default());
    let (mut sender, _tasks) = start(&state).await;
    let downloads = download_many(&mut sender).await;
    assert_eq!(sender.current_max_send_streams(), 250);
    assert_eq!(state.requests.snapshot().active, 250);
    assert_eq!(state.admission.snapshot().active, 250);
    for (mut send, _) in downloads {
        send.send_reset(h2::Reason::CANCEL);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.requests.snapshot().active != 0 || state.admission.snapshot().active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn start(state: &Arc<State>) -> (h2::client::SendRequest<Bytes>, Tasks) {
    let (client, server) = tokio::io::duplex(65536);
    let tasks = Tasks::new();
    let server_state = state.clone();
    tasks.spawn(async move {
        server_state
            .serve_h2(
                Box::new(server),
                tokio::time::Instant::now() + Duration::from_secs(4),
            )
            .await
            .unwrap();
    });
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        connection.await.unwrap();
    });
    (sender, tasks)
}
async fn download_many(
    sender: &mut h2::client::SendRequest<Bytes>,
) -> Vec<(h2::SendStream<Bytes>, h2::RecvStream)> {
    let mut downloads = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        for id in 0..250 {
            *sender = sender.clone().ready().await.unwrap();
            let request = Request::get(format!("https://localhost/t/{id}"))
                .header("referer", format!("/?x_padding={}", "X".repeat(100)))
                .body(())
                .unwrap();
            let (response, send) = sender.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            downloads.push((send, response.into_body()));
        }
    })
    .await
    .unwrap();
    downloads
}
