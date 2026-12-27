use super::*;
pub(super) async fn local() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (session, mut stream, mut peer) = open().await;
        let exercise = exercise(&session, &mut stream);
        let drain = async {
            tokio::io::copy(&mut peer, &mut tokio::io::sink())
                .await
                .unwrap();
        };
        tokio::join!(exercise, drain);
    })
    .await
    .unwrap();
}
async fn exercise(session: &Arc<AnyTlsClientSession>, stream: &mut AnyTlsStream) {
    assert_eq!(session.state.streams.lock().len(), 1);
    stream.shutdown().await.unwrap();
    assert!(session.state.streams.lock().is_empty());
    let next = session
        .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
        .await
        .unwrap();
    assert_eq!(session.state.streams.lock().len(), 1);
    drop(next);
    assert!(session.state.streams.lock().is_empty());
    assert!(!session.state.is_closed.load(Ordering::Relaxed));
    session.close();
}
pub(super) async fn cancelled() {
    let (session, mut stream, peer) = small_pipe().await;
    stream.write_all(b"first").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stream.flush())
            .await
            .is_err()
    );
    let reader = tokio::spawn(check_reader(peer));
    stream.write_all(b"second").await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    drop(session);
    tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap();
}

async fn small_pipe() -> (
    Arc<AnyTlsClientSession>,
    AnyTlsStream,
    tokio::io::DuplexStream,
) {
    let (transport, peer) = tokio::io::duplex(64);
    let padding = Arc::new(parking_lot::RwLock::new(Arc::new(
        PaddingFactory::new(b"stop=1\n0=0-0").unwrap(),
    )));
    let session = AnyTlsClientSession::new(Box::new(transport), "test", padding)
        .await
        .unwrap();
    let stream = session
        .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
        .await
        .unwrap();
    (session, stream, peer)
}
async fn check_reader(mut peer: tokio::io::DuplexStream) {
    let mut auth = [0; 34];
    peer.read_exact(&mut auth).await.unwrap();
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    let mut buffer = BytesMut::from(bytes.as_slice());
    check_payloads(&mut buffer);
}
fn check_payloads(buffer: &mut BytesMut) {
    let mut payloads = Vec::new();
    let mut fin = false;
    while let Some(frame) = FrameCodec::decode(buffer).unwrap() {
        if frame.cmd == Command::Psh {
            assert!(!fin);
            payloads.push(frame.data);
        }
        if frame.cmd == Command::Fin {
            fin = true;
        }
    }
    assert!(fin);
    assert_eq!(
        &payloads[1..],
        &[Bytes::from_static(b"first"), Bytes::from_static(b"second")]
    );
}
