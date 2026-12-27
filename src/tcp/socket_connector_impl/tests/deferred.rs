use super::*;
use crate::async_stream::{
    AsyncFlushMessage, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use std::{future::poll_fn, task::Wake};

#[derive(Default)]
struct ReadWake(AtomicUsize);
impl Wake for ReadWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

async fn deferred(connector: &SocketConnectorImpl, target: NetLocation) -> UnconnectedUdpSocket {
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    connector
        .open_direct_udp(&resolver, target.into(), DirectUdpMode::DeferredPeerOnly)
        .await
        .unwrap()
}
fn pending(stream: &mut UnconnectedUdpSocket, cx: &mut Context<'_>) {
    let mut bytes = [0; 32];
    let mut buffer = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(stream)
            .poll_read_message(cx, &mut buffer)
            .is_pending()
    );
}
fn initial(stream: &mut UnconnectedUdpSocket, cx: &mut Context<'_>, reader: &ReadWake) {
    pending(stream, cx);
    assert!(matches!(
        Pin::new(&mut *stream).poll_flush_message(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(stream.socket, UdpSocketState::Deferred { .. }));
    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
    #[cfg(any(target_os = "linux", windows))]
    check_copy(stream, cx, reader);
}
#[cfg(any(target_os = "linux", windows))]
fn check_copy(stream: &mut UnconnectedUdpSocket, cx: &mut Context<'_>, reader: &ReadWake) {
    use crate::async_stream::AsyncMessageStream;

    assert!(matches!(
        Pin::new(&mut *stream).poll_udp_copy_with_hop_limit(
            cx,
            b"copy",
            NonZeroU8::new(37).unwrap(),
        ),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected
    ));
    assert!(matches!(stream.socket, UdpSocketState::Deferred { .. }));
    assert_eq!(reader.0.load(Ordering::Relaxed), 0);
}
async fn exchange(mut stream: UnconnectedUdpSocket, origin: &UdpSocket) {
    let address = origin.local_addr().unwrap();
    let mut bytes = [0; 32];
    poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, b"request"))
        .await
        .unwrap();
    let UdpSocketState::Open { socket, .. } = &stream.socket else {
        panic!("permitted write must open one native UDP socket");
    };
    let local = socket.local_addr().unwrap();
    let (len, peer) = origin.recv_from(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..len], b"request");
    assert_eq!(peer, SocketAddr::new(address.ip(), local.port()));
    origin.send_to(b"reply", peer).await.unwrap();
    let mut reply = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut reply))
        .await
        .unwrap();
    assert_eq!(reply.filled(), b"reply");
}
fn close(mut unopened: UnconnectedUdpSocket, cx: &mut Context<'_>, reader: &ReadWake) {
    pending(&mut unopened, cx);
    assert!(matches!(
        Pin::new(&mut unopened).poll_shutdown_message(cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(unopened.socket, UdpSocketState::Closed));
    assert_eq!(reader.0.load(Ordering::Relaxed), 2);
    assert!(matches!(
        Pin::new(&mut unopened).poll_write_message(cx, b"closed"),
        Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
    ));
}
#[tokio::test]
async fn strict_direct_udp_opens_native_socket_only_when_written() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let target = NetLocation::from_ip_addr(address.ip(), address.port());
    let connector = SocketConnectorImpl::new_tcp(None, true);
    let mut stream = deferred(&connector, target.clone()).await;
    let reader = Arc::new(ReadWake::default());
    let waker = Waker::from(reader.clone());
    let cx = &mut Context::from_waker(&waker);
    initial(&mut stream, cx, &reader);
    tokio::time::timeout(Duration::from_secs(2), exchange(stream, &origin))
        .await
        .unwrap();
    assert_eq!(reader.0.load(Ordering::Relaxed), 1);
    let unopened = deferred(&connector, target).await;
    close(unopened, cx, &reader);
}
