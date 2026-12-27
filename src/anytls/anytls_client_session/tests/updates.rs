use super::*;
pub(super) async fn propagate() {
    let (state, _rx) = writer_state();
    let (unrelated, _other_rx) = writer_state();
    let expected = apply(&state, &unrelated).await;

    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut writer = RecordingWriter(log.clone());
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    write(&state, &mut writer, &payload).await;
    check_wire(&log);
    check_auth(&state, &expected).await;
    state.send_padding.store(false, Ordering::Relaxed);
    update(&state, b"stop=100\n6=256-256").await;
    log.lock().pending.clear();
    write(&state, &mut writer, &payload).await;

    assert_eq!(log.lock().pending, payload);
    assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 5);
}
async fn apply(state: &ClientSessionState, unrelated: &ClientSessionState) -> PaddingFactory {
    state.send_padding.store(true, Ordering::Relaxed);
    state.pkt_counter.store(4, Ordering::Relaxed);
    let scheme = b"stop=10\n0=9-9\n5=1048576-1048576\n6=128-128";
    update(state, scheme).await;
    let expected = PaddingFactory::new(scheme).unwrap();
    assert_eq!(state.padding.read().md5(), expected.md5());
    assert_ne!(unrelated.padding.read().md5(), expected.md5());
    assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 4);
    update(state, b"stop=invalid").await;
    assert_eq!(state.padding.read().md5(), expected.md5());
    expected
}
async fn update(state: &ClientSessionState, scheme: &'static [u8]) {
    state
        .handle_frame(Frame::with_data(
            Command::UpdatePaddingScheme,
            0,
            Bytes::from_static(scheme),
        ))
        .await
        .unwrap();
}
async fn write(state: &Arc<ClientSessionState>, writer: &mut RecordingWriter, payload: &[u8]) {
    ClientSessionState::write_with_padding(state, writer, payload, &mut BytesMut::new())
        .await
        .unwrap();
}
fn check_wire(log: &Mutex<WriteLog>) {
    let mut wire = BytesMut::from(log.lock().pending.as_slice());
    assert_eq!(wire.len(), 1 << 20);
    assert_eq!(
        FrameCodec::decode(&mut wire).unwrap().unwrap().data,
        b"payload"[..]
    );
    let mut frames = 0;
    while let Some(frame) = FrameCodec::decode(&mut wire).unwrap() {
        assert_eq!(frame.cmd, Command::Waste);
        frames += 1;
    }
    assert!(wire.is_empty());
    assert!(frames > 1);
}
async fn check_auth(state: &ClientSessionState, expected: &PaddingFactory) {
    let (transport, mut peer) = tokio::io::duplex(1024);
    let session = AnyTlsClientSession::new(Box::new(transport), "test", state.padding.clone())
        .await
        .unwrap();
    let mut auth = [0; 43];
    peer.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth[32..34], &[0, 9]);
    check_settings(&session, expected);
    drop(session);
}
fn check_settings(session: &AnyTlsClientSession, expected: &PaddingFactory) {
    let mut settings = session
        .state
        .initial_buffer
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let settings = FrameCodec::decode(&mut settings).unwrap().unwrap();
    assert_eq!(
        StringMap::from_bytes(&settings.data)
            .get("padding-md5")
            .unwrap(),
        expected.md5()
    );
}
