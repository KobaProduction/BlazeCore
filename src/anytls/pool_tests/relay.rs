use super::*;
pub(super) async fn buffered() {
    tokio::time::timeout(Duration::from_secs(3), buffered_case())
        .await
        .unwrap();
}
async fn buffered_case() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    let response = finish_first(&mut peer).await;
    let mut next = connect(&handler, &dialer).await;
    peer.opened(2).await;
    relay(&mut *stream, response).await;
    assert!(stream.write_all(b"after local shutdown").await.is_err());
    drop(stream);
    next.write_all(b"next lease").await.unwrap();
    let frame = peer.frame().await;
    assert_eq!(
        (frame.cmd, frame.stream_id, frame.data.as_ref()),
        (Command::Psh, 2, &b"next lease"[..])
    );
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}
async fn finish_first(peer: &mut Peer) -> Vec<u8> {
    let response = vec![42; 32000];
    peer.send(Command::Psh, 1, &response).await;
    peer.send(Command::Fin, 1, b"").await;
    // The heartbeat response proves FIN was processed without draining stream 1.
    peer.send(Command::HeartRequest, 0, b"").await;
    assert_eq!(peer.frame().await.cmd, Command::HeartResponse);
    response
}
async fn relay(stream: &mut dyn AsyncStream, response: Vec<u8>) {
    let (mut client, mut inbound) = tokio::io::duplex(64);
    client.write_all(b"upload still arriving").await.unwrap();
    client.shutdown().await.unwrap();
    let mut relay = Box::pin(crate::copy_bidirectional::copy_bidirectional(
        &mut inbound,
        &mut *stream,
        false,
        false,
    ));
    pending(relay.as_mut());
    let mut received = Vec::new();
    let (copied, read) = tokio::join!(relay, client.read_to_end(&mut received));
    copied.unwrap();
    read.unwrap();
    assert_eq!(received, response);
}
use std::future::Future;
use std::task::{Context, Waker};
fn pending(mut relay: Pin<&mut impl Future>) {
    assert!(
        relay
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "upload after peer FIN must not abort the backpressured response"
    );
}

pub(super) async fn sequential() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    for id in 1..=16 {
        finish_round(&mut *stream, &mut peer, id).await;
        // Drop after another checkout must not return the old lease again.
        let next = connect(&handler, &dialer).await;
        drop(stream);
        stream = next;
    }
    let mut next = next_lease(&handler, &dialer, &mut peer).await;
    check_buffered(stream, &mut *next, &mut peer).await;
    let concurrent = connect(&handler, &dialer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
    drop((next, concurrent));
}

async fn check_buffered(
    mut stream: Box<dyn AsyncStream>,
    next: &mut dyn AsyncStream,
    peer: &mut Peer,
) {
    stream.write_all(b"late").await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"buffered");
    drop(stream);
    next.write_all(b"after").await.unwrap();
    let frame = peer.frame().await;
    assert_eq!(
        (frame.cmd, frame.stream_id, frame.data.as_ref()),
        (Command::Psh, 18, &b"after"[..])
    );
}
async fn finish_round(stream: &mut dyn AsyncStream, peer: &mut Peer, id: u32) {
    if id > 1 {
        peer.opened(id).await;
    }
    peer.send(Command::Psh, id, b"response").await;
    let mut response = [0; 8];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"response");
    stream.shutdown().await.unwrap();
    assert_eq!(peer.frame().await.cmd, Command::Fin);
}
async fn next_lease(
    handler: &AnyTlsClientHandler,
    dialer: &Arc<Dialer>,
    peer: &mut Peer,
) -> Box<dyn AsyncStream> {
    peer.opened(17).await;
    peer.send(Command::Psh, 17, b"buffered").await;
    peer.send(Command::Fin, 17, b"").await;
    settle().await;
    let next = connect(handler, dialer).await;
    peer.opened(18).await;
    next
}
pub(super) async fn concurrent() {
    let handler = handler(PoolOptions::default());
    let (mut a, mut peers) = dialer(1);
    Arc::get_mut(&mut a).unwrap().key = RouteKey(vec![1, 11]);
    let (mut peer1, mut peer2) = two_peers(&handler, &a, &mut peers).await;
    let third = connect(&handler, &a).await;
    peer2.opened(2).await;
    let fourth = connect(&handler, &a).await;
    peer1.opened(2).await;
    assert_eq!(a.calls.load(Ordering::Relaxed), 2);
    drop(third);
    let (mut b, _peers_b) = dialer(2);
    Arc::get_mut(&mut b).unwrap().key = RouteKey(vec![1, 12]);
    let other_route = connect(&handler, &b).await;
    assert_eq!(b.calls.load(Ordering::Relaxed), 1);
    drop((fourth, other_route));
}

async fn two_peers(
    handler: &AnyTlsClientHandler,
    a: &Arc<Dialer>,
    peers: &mut mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) -> (Peer, Peer) {
    let first = connect(handler, a).await;
    let mut peer1 = Peer::new(peers.recv().await.unwrap()).await;
    peer1.opened(1).await;
    let second = connect(handler, a).await;
    let mut peer2 = Peer::new(peers.recv().await.unwrap()).await;
    peer2.opened(1).await;
    drop(first);
    drop(second);
    assert_eq!(peer1.frame().await.cmd, Command::Fin);
    assert_eq!(peer2.frame().await.cmd, Command::Fin);
    (peer1, peer2)
}
pub(super) async fn uot() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut peer = warm(&handler, &dialer, &mut peers).await;
    let mut udp = open_udp(&handler, &dialer, &mut peer).await;
    dns(&mut *udp, &mut peer).await;
    let _busy = connect(&handler, &dialer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
    drop(udp);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let _tcp = connect(&handler, &dialer).await;
    peer.opened(3).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
}

async fn warm(
    handler: &AnyTlsClientHandler,
    dialer: &Arc<Dialer>,
    peers: &mut mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) -> Peer {
    let stream = connect(handler, dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    peer.send(Command::ServerSettings, 0, b"v=2").await;
    settle().await;
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    peer
}
async fn open_udp(
    handler: &AnyTlsClientHandler,
    dialer: &Arc<Dialer>,
    peer: &mut Peer,
) -> Box<dyn AsyncMessageStream> {
    let udp = tokio::time::timeout(
        Duration::from_secs(1),
        handler.connect_client_udp(transport(dialer), target()),
    )
    .await
    .unwrap()
    .unwrap();
    peer.opened(2).await;
    let mut header = Vec::new();
    while header.len() < 8 {
        header.extend_from_slice(&peer.frame().await.data);
    }
    assert_eq!(header, [1, 1, 127, 0, 0, 1, 0x30, 0x39]);
    peer.send(Command::SynAck, 2, b"").await;
    udp
}
async fn dns(udp: &mut dyn AsyncMessageStream, peer: &mut Peer) {
    futures::future::poll_fn(|cx| Pin::new(&mut *udp).poll_write_message(cx, b"dns"))
        .await
        .unwrap();
    futures::future::poll_fn(|cx| Pin::new(&mut *udp).poll_flush_message(cx))
        .await
        .unwrap();
    assert_eq!(&peer.frame().await.data[..], b"\0\x03dns");
    peer.send(Command::Psh, 2, b"\0\x03dns").await;
    let mut response = [0; 8];
    let mut read = ReadBuf::new(&mut response);
    futures::future::poll_fn(|cx| Pin::new(&mut *udp).poll_read_message(cx, &mut read))
        .await
        .unwrap();
    assert_eq!(read.filled(), b"dns");
}
