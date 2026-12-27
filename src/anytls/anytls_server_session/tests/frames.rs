use super::*;
fn guarded() -> (Arc<AnyTlsSession>, DuplexStream, Runner) {
    let (client, server) = duplex(8192);
    let padding = PaddingFactory::default_factory();
    let session = framing_session(client, padding);

    let session_clone = Arc::clone(&session);
    let run_task =
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
            async move { session_clone.run().await },
        ));
    (session, server, run_task)
}
async fn start() -> (Arc<AnyTlsSession>, DuplexStream, JoinHandle<()>) {
    let (client, mut server) = duplex(8192);
    let padding = PaddingFactory::default_factory();
    let session = framing_session(client, padding);

    let session_clone = Arc::clone(&session);
    let run_task = tokio::spawn(async move {
        let _ = session_clone.run().await;
    });

    send_settings(&mut server).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    (session, server, run_task)
}
async fn send_settings(server: &mut DuplexStream) {
    let mut settings = StringMap::new();
    settings.insert("v", "2");
    settings.insert("padding-md5", PaddingFactory::default_factory().md5());
    let settings_frame = Frame::with_data(Command::Settings, 0, Bytes::from(settings.to_bytes()));
    server.write_all(&settings_frame.encode()).await.unwrap();
}
pub(super) async fn missing_settings() {
    let (session, mut server, run_task) = guarded();
    // Send SYN without Settings first
    let syn_frame = Frame::control(Command::Syn, 1);
    server.write_all(&syn_frame.encode()).await.unwrap();

    let frame = read_frame(&mut server).await;
    assert_eq!(frame.cmd, Command::Alert);
    assert_eq!(frame.stream_id, 0);
    assert_eq!(frame.data.as_ref(), b"client did not send its settings");
    let error = timeout(Duration::from_secs(5), run_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(session.is_closed());
}
pub(super) async fn heartbeat() {
    let (session, mut server, run_task) = guarded();
    send_settings(&mut server).await;
    check_settings(read_frame(&mut server).await);
    // Send heartbeat request
    let heart_request = Frame::control(Command::HeartRequest, 0);
    server.write_all(&heart_request.encode()).await.unwrap();

    let response = read_frame(&mut server).await;
    assert_eq!(response.cmd, Command::HeartResponse);
    assert_eq!(response.stream_id, 0);
    assert!(response.data.is_empty());

    session.close().await;
    timeout(Duration::from_secs(5), run_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
fn check_settings(settings: Frame) {
    assert_eq!(settings.cmd, Command::ServerSettings);
    assert_eq!(settings.stream_id, 0);
    assert_eq!(
        StringMap::from_bytes(&settings.data)
            .get("v")
            .map(String::as_str),
        Some("2")
    );
}
pub(super) async fn orphan_push() {
    let (session, mut server, run_task) = start().await;
    // Send PSH for stream 999 (never opened)
    // This should NOT crash the session
    let psh = Frame::data(999, Bytes::from("orphan data"));
    server.write_all(&psh.encode()).await.unwrap();

    // Session should still be alive - send heartbeat to verify
    tokio::time::sleep(Duration::from_millis(100)).await;
    let heart = Frame::control(Command::HeartRequest, 0);
    let result = server.write_all(&heart.encode()).await;
    assert!(result.is_ok());

    session.close().await;
    run_task.abort();
}
pub(super) async fn orphan_fin() {
    let (session, mut server, run_task) = start().await;
    // Send FIN for stream 999 (never opened)
    // Should be gracefully ignored
    let fin = Frame::control(Command::Fin, 999);
    server.write_all(&fin.encode()).await.unwrap();

    // Session should still be alive
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!session.is_closed());

    session.close().await;
    run_task.abort();
}
pub(super) async fn waste() {
    let (session, mut server, run_task) = start().await;
    // Send waste (padding) frame with data
    let padding_data = vec![0u8; 500];
    let waste = Frame::with_data(Command::Waste, 0, Bytes::from(padding_data));
    server.write_all(&waste.encode()).await.unwrap();

    // Session should still function
    tokio::time::sleep(Duration::from_millis(100)).await;
    let syn = Frame::control(Command::Syn, 1);
    let result = server.write_all(&syn.encode()).await;
    assert!(result.is_ok());

    session.close().await;
    run_task.abort();
}
pub(super) async fn update() {
    let (session, mut server, run_task) = guarded();
    // Send settings with mismatched padding MD5
    let mut settings = StringMap::new();
    settings.insert("v", "2");
    settings.insert("padding-md5", "different_md5_value");
    let settings_frame = Frame::with_data(Command::Settings, 0, Bytes::from(settings.to_bytes()));
    server.write_all(&settings_frame.encode()).await.unwrap();

    let update = read_frame(&mut server).await;
    assert_eq!(update.cmd, Command::UpdatePaddingScheme);
    assert_eq!(update.stream_id, 0);
    assert_eq!(update.data.as_ref(), session.padding.raw_scheme());
    assert_eq!(read_frame(&mut server).await.cmd, Command::ServerSettings);

    finish(session, run_task).await;
}
async fn finish(session: Arc<AnyTlsSession>, run_task: Runner) {
    session.close().await;
    timeout(Duration::from_secs(5), run_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
pub(super) async fn alert() {
    let (session, mut server, run_task) = start().await;
    // Send Alert from client
    let alert = Frame::with_data(Command::Alert, 0, Bytes::from("client error"));
    server.write_all(&alert.encode()).await.unwrap();

    // Session should close
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(session.is_closed());

    run_task.abort();
}
