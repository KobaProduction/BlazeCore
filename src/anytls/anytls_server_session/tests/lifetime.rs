use super::*;
pub(super) async fn established() {
    let (conn, _peer) = duplex(8192);
    let mut session = framing_session(conn, PaddingFactory::default_factory());
    Arc::get_mut(&mut session).unwrap().udp_enabled = true;
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    open_streams(&session).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::task::yield_now().await;
    assert!(!session.stream_tasks.lock().contains_key(&1));
    assert!(session.stream_tasks.lock().contains_key(&2));
    session.close().await;
}
async fn open_streams(session: &Arc<AnyTlsSession>) {
    session
        .handle_frame(Frame::control(Command::Syn, 1))
        .await
        .unwrap();
    session
        .handle_frame(Frame::control(Command::Syn, 2))
        .await
        .unwrap();
    let mut destination = vec![3, UOT_V1_MAGIC_ADDRESS.len() as u8];
    destination.extend_from_slice(UOT_V1_MAGIC_ADDRESS.as_bytes());
    destination.extend_from_slice(&[0, 0]);
    session
        .handle_frame(Frame::data(2, Bytes::from(destination)))
        .await
        .unwrap();
}
pub(super) async fn cancel() {
    let (conn, mut peer) = duplex(8192);
    let session = framing_session(conn, PaddingFactory::default_factory());
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    let run_session = session.clone();
    let run = tokio::spawn(async move { run_session.run().await });
    let syn = Frame::control(Command::Syn, 1).encode();
    peer.write_all(&syn).await.unwrap();
    wait_for_task(&session).await;
    run.abort();
    let _ = run.await;
    assert!(session.is_closed());
    assert!(session.stream_tasks.lock().is_empty());
    assert!(session.streams.read().is_empty());
    let weak = Arc::downgrade(&session);
    drop(session);
    wait_for_drop(weak).await;
}
async fn wait_for_task(session: &AnyTlsSession) {
    timeout(Duration::from_secs(1), async {
        while session.stream_tasks.lock().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn wait_for_drop(weak: std::sync::Weak<AnyTlsSession>) {
    timeout(Duration::from_secs(1), async {
        while weak.strong_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
