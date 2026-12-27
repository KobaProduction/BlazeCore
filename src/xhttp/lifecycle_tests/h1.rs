use super::*;
use crate::xhttp::stream::{Stream, Writer};
use tokio::sync::{mpsc::Sender, oneshot};
type Ack = oneshot::Sender<Body>;
type Packet = (Bytes, Ack);
struct H1PacketPeer {
    address: SocketAddr,
    packets: tokio::sync::mpsc::Receiver<Packet>,
    downloads: tokio::sync::mpsc::Receiver<crate::xhttp::stream::Writer>,
    _tasks: Tasks,
}

impl H1PacketPeer {
    async fn new() -> Self {
        let (listener, address) = listen().await;
        let (seen, packets) = tokio::sync::mpsc::channel(8);
        let (download, downloads) = tokio::sync::mpsc::channel(8);
        let tasks = Tasks::new();
        tasks.spawn(listen_packets(listener, seen, download));
        Self {
            address,
            packets,
            downloads,
            _tasks: tasks,
        }
    }

    fn dialer(&self) -> Arc<Dialer> {
        Arc::new(Dialer {
            address: self.address,
            key: RouteKey(vec![1]),
            opens: AtomicUsize::new(0),
        })
    }
}
async fn listen_packets(listener: Listener, seen: Sender<Packet>, download: Sender<Writer>) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let seen = seen.clone();
        let download = download.clone();
        connections.spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                answer(request, seen.clone(), download.clone())
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                .await;
        });
    }
}
async fn answer(
    request: Request<hyper::body::Incoming>,
    seen: Sender<Packet>,
    download: Sender<Writer>,
) -> io::Result<Response<Body>> {
    let body = if request.method() == http::Method::GET {
        let (writer, reader) = pipe(Memory::new(Arc::new(Budget::new(None)), None));
        download.send(writer).await.unwrap();
        Body::stream(reader)
    } else {
        let bytes = request
            .into_body()
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        let (ack, acknowledged) = tokio::sync::oneshot::channel();
        seen.send((bytes, ack)).await.unwrap();
        acknowledged.await.unwrap_or(Body::Empty)
    };
    Ok::<_, io::Error>(Response::new(body))
}
async fn open(client: &Arc<Client>, route: &Arc<Dialer>) -> Stream {
    loop {
        match client.open(route.clone()).await {
            Ok(session) => break session,
            Err(_) => tokio::task::yield_now().await,
        }
    }
}
async fn timed(run: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .unwrap();
}
pub(super) async fn reuse() {
    timed(reuse_case()).await;
}
fn reuse_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "xmux": {"maxConnections": 1},
        "pool": {"max_h1_connections": 2},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp)
}
async fn reuse_case() {
    let mut peer = H1PacketPeer::new().await;
    let client = reuse_client();
    let first_route = peer.dialer();
    let other_route = dial(peer.address, 2);
    for (route, payload, expected_dials) in [
        (&first_route, b"one", 2),
        (&first_route, b"two", 3),
        (&other_route, b"new", 2),
    ] {
        let mut session = open(&client, route).await;
        exchange(&mut peer, &mut session, &client, route, payload).await;
        assert_eq!(route.opens.load(Ordering::Relaxed), expected_dials);
    }
}
async fn exchange(
    peer: &mut H1PacketPeer,
    session: &mut Stream,
    client: &Arc<Client>,
    route: &Arc<Dialer>,
    payload: &[u8],
) {
    let mut download = peer.downloads.recv().await.unwrap();
    session.write_all(payload).await.unwrap();
    let (packet, acknowledge) = peer.packets.recv().await.unwrap();
    assert_eq!(packet.as_ref(), payload);
    assert!(
        client.open(route.clone()).await.is_err(),
        "both H1 sockets are in use"
    );
    acknowledge.send(Body::Empty).ok().unwrap();
    session.shutdown().await.unwrap();
    assert!(
        client.open(route.clone()).await.is_err(),
        "the download still owns its socket"
    );
    download.shutdown().await.unwrap();
    assert_eq!(session.read(&mut [0; 1]).await.unwrap(), 0);
}
pub(super) async fn batch() {
    timed(batch_case()).await;
}
async fn batch_case() {
    let mut peer = H1PacketPeer::new().await;
    let client = batch_client();
    let dialer = peer.dialer();
    let mut stream = client.open(dialer.clone()).await.unwrap();
    stream.write_all(b"first").await.unwrap();
    let (first, first_ack) = peer.packets.recv().await.unwrap();
    assert_eq!(first.as_ref(), b"first");

    let payload: Vec<_> = (0..100040).map(|index| (index % 251) as u8).collect();
    // Flush acknowledges bounded collection even while the previous ACK is held.
    stream.write_all(&payload[..99986]).await.unwrap();
    stream.flush().await.unwrap();
    stream.write_all(&payload[99986..]).await.unwrap();
    assert!(peer.packets.try_recv().is_err());
    drain(&mut peer, &mut stream, &payload, first_ack).await;
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
}
fn batch_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes": 100003,
        "sc_min_posts_interval_ms": 1,
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp)
}
async fn drain(peer: &mut H1PacketPeer, stream: &mut Stream, payload: &[u8], first_ack: Ack) {
    let mut shutdown = Box::pin(stream.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());

    first_ack.send(Body::Empty).ok().unwrap();
    let (second, second_ack) = peer.packets.recv().await.unwrap();
    assert_eq!(second.as_ref(), &payload[..100003]);
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(peer.packets.try_recv().is_err());
    second_ack.send(Body::Empty).ok().unwrap();
    let (tail, tail_ack) = peer.packets.recv().await.unwrap();
    assert_eq!(tail.as_ref(), &payload[100003..]);
    assert!(futures::poll!(&mut shutdown).is_pending());
    tail_ack.send(Body::Empty).ok().unwrap();
    shutdown.await.unwrap();
}
pub(super) async fn capped() {
    timed(capped_case()).await;
}
async fn capped_case() {
    let mut peer = H1PacketPeer::new().await;
    let config = serde_json::from_value(serde_json::json!({
        "sc_min_posts_interval_ms": 1,
        "limits": {"max_session_buffered_bytes": crate::xhttp::stream::CHUNK},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp);
    let mut stream = client.open(peer.dialer()).await.unwrap();
    check_capped(&mut peer, &mut stream).await;
    let mut download = peer.downloads.recv().await.unwrap();
    download.write_all(b"reply").await.unwrap();
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
}
async fn check_capped(peer: &mut H1PacketPeer, stream: &mut Stream) {
    stream.write_all(b"first").await.unwrap();
    let (_, first_ack) = peer.packets.recv().await.unwrap();
    stream
        .write_all(&vec![42; crate::xhttp::stream::CHUNK])
        .await
        .unwrap();
    let mut flushed = Box::pin(stream.flush());
    assert!(futures::poll!(&mut flushed).is_pending());
    first_ack.send(Body::Empty).ok().unwrap();
    flushed.await.unwrap();
    let (next, ack) = peer.packets.recv().await.unwrap();
    assert_eq!(next.as_ref(), vec![42; crate::xhttp::stream::CHUNK]);
    ack.send(Body::Empty).ok().unwrap();
    stream.shutdown().await.unwrap();
}
pub(super) async fn discard() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for cancel in [false, true] {
            discard_case(cancel).await;
        }
    })
    .await
    .unwrap();
}
async fn discard_case(cancel: bool) {
    let mut peer = H1PacketPeer::new().await;
    let client = discard_client();
    let dialer = peer.dialer();
    let mut stream = client.open(dialer.clone()).await.unwrap();
    stream.write_all(b"first").await.unwrap();
    let (_, ack) = peer.packets.recv().await.unwrap();
    stream.write_all(&vec![42; 100000]).await.unwrap();
    stream.flush().await.unwrap();
    if !cancel {
        ack.send(Body::Chunks([Bytes::from_static(b"invalid")].into()))
            .ok()
            .unwrap();
        assert!(stream.shutdown().await.is_err());
    }
    drop(stream);
    let _replacement = open(&client, &dialer).await;
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 4);
    assert!(peer.packets.try_recv().is_err());
}
fn discard_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_min_posts_interval_ms": 1,
        "pool": {"max_h1_connections": 2}, "protocol": {"type": "socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp)
}
pub(super) async fn headroom() {
    timed(headroom_case()).await;
}
async fn headroom_case() {
    let mut peer = H1PacketPeer::new().await;
    let config = serde_json::from_value(serde_json::json!({
        "sc_min_posts_interval_ms": 1,
        "limits": {"max_session_buffered_bytes": 256 * 1024},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp);
    let mut stream = client.open(peer.dialer()).await.unwrap();
    stream.write_all(b"first").await.unwrap();
    let (_, first_ack) = peer.packets.recv().await.unwrap();
    headroom_before_ack(&mut peer, stream, first_ack).await;
}
async fn headroom_before_ack(peer: &mut H1PacketPeer, stream: Stream, first_ack: Ack) {
    let mut download = peer.downloads.recv().await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let writing = tokio::spawn(async move {
        write.write_all(&vec![42; 512 * 1024]).await.unwrap();
        write.shutdown().await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    download.write_all(b"reply before ack").await.unwrap();
    let mut reply = [0; 16];
    read.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply before ack");
    first_ack.send(Body::Empty).ok().unwrap();
    flush_all(peer).await;
    writing.await.unwrap();
}
async fn flush_all(peer: &mut H1PacketPeer) {
    let mut uploaded = 0;
    while uploaded < 512 * 1024 {
        let (bytes, ack) = peer.packets.recv().await.unwrap();
        assert!(bytes.iter().all(|byte| *byte == 42));
        uploaded += bytes.len();
        ack.send(Body::Empty).ok().unwrap();
    }
    assert_eq!(uploaded, 512 * 1024);
}
#[derive(Debug)]
struct PairedDialer {
    inner: Dialer,
    barrier: tokio::sync::Barrier,
    fail: bool,
}
#[async_trait]
impl CarrierDialer for PairedDialer {
    fn route_key(&self) -> &RouteKey {
        &self.inner.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        let leader = self.barrier.wait().await.is_leader();
        if self.fail {
            if leader {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            std::future::pending::<()>().await;
        }
        self.inner.open_stream().await
    }
}
pub(super) async fn split() {
    timed(split_case()).await;
}
async fn split_case() {
    let peer = H1PacketPeer::new().await;
    let config = serde_json::from_value(serde_json::json!({
        "pool": {"max_h1_connections": 2}, "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp);
    for fail in [true, false] {
        let dialer = paired(&peer, fail);
        let result = client.open(dialer.clone()).await;
        assert_eq!(result.is_err(), fail);
        assert_eq!(
            dialer.inner.opens.load(Ordering::Relaxed),
            if fail { 0 } else { 2 }
        );
    }
}
fn paired(peer: &H1PacketPeer, fail: bool) -> Arc<PairedDialer> {
    Arc::new(PairedDialer {
        inner: Dialer {
            address: peer.address,
            key: RouteKey(vec![1]),
            opens: AtomicUsize::new(0),
        },
        barrier: tokio::sync::Barrier::new(2),
        fail,
    })
}
pub(super) async fn xmux() {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let config = serde_json::from_value(serde_json::json!({"protocol":{"type":"socks"}})).unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::StreamOne);
    let dialer = dial(address, 1);
    let mut sessions = Vec::new();
    for index in 0..5u8 {
        let mut session = client.open(dialer.clone()).await.unwrap();
        session.write_all(&[index]).await.unwrap();
        session.flush().await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), session.read_u8()).await;
        assert_eq!(received.unwrap().unwrap(), index);
        sessions.push(session);
    }
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 3);
}
