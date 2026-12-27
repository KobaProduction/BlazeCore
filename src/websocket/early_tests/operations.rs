use super::*;
pub(super) async fn empty() {
    for operation in ["read", "flush", "shutdown", "ping"] {
        let (client, mut peer) = tokio::io::duplex(8192);
        let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        assert!(futures::poll!(Box::pin(peer.read(&mut [0]))).is_pending());
        let task = tokio::spawn(send_banner(peer, operation));
        operate(&mut stream, operation).await;
        let mut banner = [0; 6];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        task.await.unwrap();
    }
}
async fn send_banner(peer: tokio::io::DuplexStream, operation: &str) -> WebsocketStream {
    let mut ws = accept(Box::new(peer), 32, None, &[]).await;
    ws.write_all(b"banner").await.unwrap();
    ws.flush().await.unwrap();
    if operation == "shutdown" {
        assert_eq!(ws.read(&mut [0]).await.unwrap(), 0);
    }
    ws
}
async fn operate(stream: &mut EarlyWebsocketStream, operation: &str) {
    match operation {
        "flush" => stream.flush().await.unwrap(),
        "shutdown" => stream.shutdown().await.unwrap(),
        "ping" => {
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_ping(cx))
                .await
                .unwrap();
        }
        _ => (),
    }
}
pub(super) async fn cancelled() {
    for read_first in [false, true] {
        check_cancel(read_first).await;
    }
}
async fn check_cancel(read_first: bool) {
    let (client, mut peer) = tokio::io::duplex(1);
    let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
    stream.write_all(b"early").await.unwrap();
    let reader = Arc::new(WakeCount::default());
    let writer = Arc::new(WakeCount::default());
    poll_both(&mut stream, reader.clone(), writer.clone(), read_first);
    let first = peer.read_u8().await.unwrap();
    assert!(reader.0.load(Ordering::SeqCst) > 0);
    assert!(writer.0.load(Ordering::SeqCst) > 0);
    let task = tokio::spawn(async move {
        let peer = PrependStream::new(peer, Some(vec![first].into_boxed_slice()));
        accept(Box::new(peer), 32, None, b"early").await;
    });
    tokio::time::timeout(Duration::from_secs(5), stream.flush())
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
}

fn poll_both(
    stream: &mut EarlyWebsocketStream,
    reader: Arc<WakeCount>,
    writer: Arc<WakeCount>,
    read_first: bool,
) {
    let rw = waker(reader);
    let ww = waker(writer);
    if !read_first {
        pending_write(stream, &ww);
    }
    assert!(
        Pin::new(&mut *stream)
            .poll_read(&mut Context::from_waker(&rw), &mut ReadBuf::new(&mut [0]))
            .is_pending()
    );

    if read_first {
        pending_write(stream, &ww);
    }
}
fn pending_write(stream: &mut EarlyWebsocketStream, ww: &std::task::Waker) {
    assert!(
        Pin::new(stream)
            .poll_flush(&mut Context::from_waker(ww))
            .is_pending()
    );
}
pub(super) async fn idle() {
    let (client, mut peer) = tokio::io::duplex(8192);
    let mut options = handshake_options(32, Some("Sec-WebSocket-Protocol"));
    Arc::get_mut(&mut options).unwrap().ping_type = WebsocketPingType::Disabled;
    let mut stream = EarlyWebsocketStream::new(Box::new(client), options);
    no_ops(&mut stream).await;
    tokio::time::advance(crate::util::STREAM_SETUP_TIMEOUT + Duration::from_secs(1)).await;
    assert!(futures::poll!(Box::pin(peer.read_u8())).is_pending());
    stream.write_all(b"early").await.unwrap();
    let (result, _peer) = tokio::join!(
        stream.flush(),
        accept(Box::new(peer), 32, Some("Sec-WebSocket-Protocol"), b"early")
    );
    result.unwrap();
}
async fn no_ops(stream: &mut EarlyWebsocketStream) {
    assert_eq!(
        stream
            .write_vectored(&[io::IoSlice::new(&[])])
            .await
            .unwrap(),
        0
    );
    assert!(
        !std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_ping(cx))
            .await
            .unwrap()
    );
}
