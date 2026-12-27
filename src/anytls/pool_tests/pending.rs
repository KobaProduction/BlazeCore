use super::*;
use std::task::{Context, Poll, Waker};
pub(super) async fn backlog() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    queue(&mut *stream, &mut peer).await;
    let mut next = connect(&handler, &dialer).await;
    check_live(&mut *next, &mut peer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

async fn queue(stream: &mut dyn AsyncStream, peer: &mut Peer) {
    peer.opened(1).await;
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    settle().await;
    stream.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    for _ in 0..4 {
        stream.write_all(b"queued").await.unwrap();
    }
    peer.send(Command::Fin, 1, b"").await;
    settle().await;
}
async fn check_live(next: &mut dyn AsyncStream, peer: &mut Peer) {
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    next.write_all(b"live")
        .await
        .expect("watchdog timed the previous lease's backlog");
    for _ in 0..5 {
        assert_eq!(peer.frame().await.cmd, Command::Psh);
    }
    peer.opened(2).await;
    assert_eq!(&peer.frame().await.data[..], b"live");
    peer.send(Command::Psh, 2, b"ok").await;
    next.read_exact(&mut [0; 2]).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    next.write_all(b"still live").await.unwrap();
}
pub(super) async fn wake() {
    for operation in ["write", "flush", "shutdown"] {
        check_wake(operation).await;
    }
}
async fn check_wake(operation: &str) {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    stream.write_all(&[7; 32000]).await.unwrap();
    settle().await;
    check_pending(&mut *stream, &mut peer, operation).await;
    if operation == "shutdown" {
        assert!(stream.write_all(b"after local shutdown").await.is_err());
    }
    drain(&mut peer, operation).await;
    let _next = connect(&handler, &dialer).await;
    peer.opened(2).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

async fn check_pending(stream: &mut dyn AsyncStream, peer: &mut Peer, operation: &str) {
    let count = Arc::new(WakeCount::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);

    if operation == "write" {
        fill(stream, &mut cx);
    }
    assert!(poll(stream, &mut cx, operation).is_pending(), "{operation}");
    settle().await;
    count.0.store(0, Ordering::Relaxed);
    peer.send(Command::Fin, 1, b"").await;
    settle().await;
    assert!(count.0.load(Ordering::Relaxed) > 0, "{operation} not woken");
    assert!(
        matches!(poll(stream, &mut cx, operation), Poll::Ready(Ok(()))),
        "terminal {operation}"
    );
}
fn fill(stream: &mut dyn AsyncStream, cx: &mut Context<'_>) {
    for _ in 0..super::super::anytls_stream::STREAM_CHANNEL_BUFFER {
        assert!(matches!(poll(stream, cx, "write"), Poll::Ready(Ok(()))));
    }
}
fn poll(
    stream: &mut dyn AsyncStream,
    cx: &mut Context<'_>,
    operation: &str,
) -> Poll<io::Result<()>> {
    match operation {
        "write" => Pin::new(&mut *stream)
            .poll_write(cx, b"blocked")
            .map_ok(|_| ()),
        "flush" => Pin::new(&mut *stream).poll_flush(cx),
        _ => Pin::new(&mut *stream).poll_shutdown(cx),
    }
}
async fn drain(peer: &mut Peer, operation: &str) {
    assert_eq!(peer.frame().await.cmd, Command::Psh);
    if operation == "write" {
        for _ in 0..super::super::anytls_stream::STREAM_CHANNEL_BUFFER {
            let frame = peer.frame().await;
            assert_eq!((frame.cmd, frame.stream_id), (Command::Psh, 1));
            assert_eq!(frame.data.as_ref(), b"blocked");
        }
    } else if operation == "shutdown" {
        assert_eq!(peer.frame().await.cmd, Command::Fin);
    }
}
