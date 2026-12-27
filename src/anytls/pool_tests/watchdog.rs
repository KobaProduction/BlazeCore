use super::*;
pub(super) async fn silent() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let (stream, mut peer) = warm_v2_second_lease(&handler, &dialer, &mut peers).await;
    check_active(stream, &mut peer).await;
    let stream = connect(&handler, &dialer).await;
    peer.opened(3).await;
    check_expiry(stream, &mut peer).await;
    let _replacement = connect(&handler, &dialer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
}

async fn check_active(mut stream: Box<dyn AsyncStream>, peer: &mut Peer) {
    peer.send(Command::Psh, 2, b"x").await;
    stream.read_exact(&mut [0; 1]).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    stream.write_all(b"still live").await.unwrap();
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Psh);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
}
async fn check_expiry(mut stream: Box<dyn AsyncStream>, peer: &mut Peer) {
    tokio::time::advance(Duration::from_millis(2999)).await;
    settle().await;
    stream.write_all(b"before deadline").await.unwrap();
    assert_eq!(peer.frame().await.data.as_ref(), b"before deadline");
    tokio::time::advance(Duration::from_millis(2)).await;
    settle().await;
    assert!(stream.write_all(b"closed").await.is_err());
    drop(stream);
}
pub(super) async fn slow() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let (mut stream, mut peer) = warm_v2_second_lease(&handler, &dialer, &mut peers).await;

    let payload = vec![42; u16::MAX as usize];
    slow_frame(&mut *stream, &mut peer, &payload).await;
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let _next = connect(&handler, &dialer).await;
    peer.opened(3).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

async fn slow_frame(stream: &mut dyn AsyncStream, peer: &mut Peer, payload: &[u8]) {
    let frame = Frame::with_data(Command::Psh, 2, Bytes::copy_from_slice(payload)).encode();
    peer.io
        .write_all(&frame[..FRAME_HEADER_SIZE])
        .await
        .unwrap();
    settle().await;
    for chunk in frame[FRAME_HEADER_SIZE..].chunks(4096) {
        tokio::time::advance(Duration::from_millis(500)).await;
        settle().await;
        stream.write_all(b"live").await.unwrap();
        assert_eq!(&peer.frame().await.data[..], b"live");
        peer.io.write_all(chunk).await.unwrap();
        settle().await;
    }
}
pub(super) async fn partial() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let (mut stream, mut peer) = warm_v2_second_lease(&handler, &dialer, &mut peers).await;

    let frame = Frame::with_data(Command::Psh, 2, Bytes::from_static(b"response")).encode();
    peer.io
        .write_all(&frame[..FRAME_HEADER_SIZE - 1])
        .await
        .unwrap();
    settle().await;
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    assert!(stream.write_all(b"closed").await.is_err());
}

pub(super) async fn stale() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let (stream, mut peer) = warm_v2_second_lease(&handler, &dialer, &mut peers).await;

    let frame = Frame::with_data(Command::Psh, 2, Bytes::from_static(b"response")).encode();
    peer.io
        .write_all(&frame[..FRAME_HEADER_SIZE])
        .await
        .unwrap();
    settle().await;
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let mut stream = connect(&handler, &dialer).await;
    peer.opened(3).await;
    finish_frame(&mut peer, &frame).await;
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    assert!(stream.write_all(b"closed").await.is_err());
}

async fn finish_frame(peer: &mut Peer, frame: &[u8]) {
    peer.io
        .write_all(&frame[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + 1])
        .await
        .unwrap();
    settle().await;
    peer.io
        .write_all(&frame[FRAME_HEADER_SIZE + 1..])
        .await
        .unwrap();
    settle().await;
}
