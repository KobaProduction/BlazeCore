use super::*;
pub(super) async fn finish() {
    timeout(Duration::from_secs(30), exercise_idle_shutdown(true))
        .await
        .unwrap();
}

pub(super) async fn stalled() {
    timeout(Duration::from_secs(30), exercise_idle_shutdown(false))
        .await
        .unwrap();
}

struct IdleSession {
    sender: h2::client::SendRequest<Bytes>,
    ping: h2::PingPong,
    inbound_rx: mpsc::Receiver<InboundStream>,
    closed: Arc<AtomicBool>,
    writes: H2Writes,
    drivers: JoinSet<()>,
}
async fn exercise_idle_shutdown(finish_stream: bool) {
    let IdleSession {
        mut sender,
        mut ping,
        mut inbound_rx,
        closed,
        writes,
        mut drivers,
    } = start().await;
    let (stream, mut inbound) = open_idle_stream(&mut sender, &mut inbound_rx).await;
    let drain_started = assert_idle_goaway(&writes, &mut ping, sender, &closed).await;

    if finish_stream {
        finish_idle_stream(stream, inbound).await;
    } else {
        assert_stalled_stream_deadline(&mut inbound, drain_started, &closed).await;
    }
    finish_drivers(&mut drivers, &closed, &writes).await;
}
async fn finish_drivers(drivers: &mut JoinSet<()>, closed: &AtomicBool, writes: &H2Writes) {
    while let Some(result) = drivers.join_next().await {
        result.unwrap();
    }
    assert!(closed.load(Ordering::Relaxed));
    writes.assert_graceful_goaway();
}
async fn start() -> IdleSession {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_io, server_io) = tokio::io::duplex(65536);
    let writes = H2Writes::default();
    let (client, server) = tokio::join!(
        h2::client::handshake(client_io),
        h2::server::handshake(writes.wrap(server_io)),
    );
    spawn(client.unwrap(), server.unwrap(), writes, resources)
}
fn spawn<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    (sender, client): (
        h2::client::SendRequest<Bytes>,
        h2::client::Connection<DuplexStream, Bytes>,
    ),
    mut server: h2::server::Connection<IO, Bytes>,
    writes: H2Writes,
    resources: Arc<ResourceScope>,
) -> IdleSession {
    let ping = server.ping_pong().unwrap();
    let (inbound_tx, inbound_rx) = mpsc::channel(8);
    let closed = Arc::new(AtomicBool::new(false));
    let mut drivers = JoinSet::new();
    let closed_flag = closed.clone();
    drivers.spawn(accept(server, inbound_tx, closed_flag, resources));
    drivers.spawn(async move { client.await.unwrap() });
    IdleSession {
        sender,
        ping,
        inbound_rx,
        closed,
        writes,
        drivers,
    }
}
async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
    server: h2::server::Connection<IO, Bytes>,
    inbound_tx: mpsc::Sender<InboundStream>,
    closed_flag: Arc<AtomicBool>,
    resources: Arc<ResourceScope>,
) {
    // Synthetic inactivity isolates the idle branch from control-frame
    // activity; the real-peer test covers normal PING keepalive.
    H2MuxServerSession::accept_loop(
        server,
        inbound_tx,
        closed_flag,
        ActivityTracker::already_idle(),
        &resources,
    )
    .await;
}
async fn open_idle_stream(
    sender: &mut h2::client::SendRequest<Bytes>,
    inbound_rx: &mut mpsc::Receiver<InboundStream>,
) -> (H2MuxStream, InboundStream) {
    let location = crate::address::NetLocation::from_str("echo.test:1234", None).unwrap();
    let (response, mut body) = sender.send_request(request(), false).unwrap();
    body.send_data(
        StreamRequest::tcp(location).encode().unwrap().freeze(),
        false,
    )
    .unwrap();
    let mut inbound = inbound_rx.recv().await.unwrap();
    let mut stream = H2MuxStream::new(body, response.await.unwrap().into_body());
    inbound.stream.write_all(b"before").await.unwrap();
    let mut before = [0; 7];
    stream.read_exact(&mut before).await.unwrap();
    assert_eq!(&before, b"\0before");
    (stream, inbound)
}
fn request() -> http::Request<()> {
    http::Request::builder()
        .uri("https://localhost/")
        .body(())
        .unwrap()
}
async fn assert_idle_goaway(
    writes: &H2Writes,
    ping: &mut h2::PingPong,
    sender: h2::client::SendRequest<Bytes>,
    closed: &AtomicBool,
) -> tokio::time::Instant {
    tokio::time::advance(IDLE_TIMEOUT / 6).await;
    writes.wait_for_goaway().await;
    let drain_started = tokio::time::Instant::now();
    // The ACK follows GOAWAY processing in the peer's read loop.
    ping.ping(h2::Ping::opaque()).await.unwrap();
    let error = sender.ready().await.unwrap_err();
    assert!(error.is_go_away());
    assert_eq!(error.reason(), Some(h2::Reason::NO_ERROR));
    assert!(!closed.load(Ordering::Relaxed));
    drain_started
}

async fn finish_idle_stream(mut stream: H2MuxStream, mut inbound: InboundStream) {
    stream.write_all(b"after").await.unwrap();
    let mut received = [0; 5];
    inbound.stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"after");
    inbound.stream.write_all(&received).await.unwrap();
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"after");
    stream.shutdown().await.unwrap();
    assert_eq!(inbound.stream.read(&mut [0]).await.unwrap(), 0);
    inbound.stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    drop(stream);
    drop(inbound);
}

async fn assert_stalled_stream_deadline(
    inbound: &mut InboundStream,
    drain_started: tokio::time::Instant,
    closed: &AtomicBool,
) {
    let before_deadline = SHUTDOWN_DRAIN_TIMEOUT - Duration::from_millis(1);
    tokio::time::advance(before_deadline).await;
    assert!(!closed.load(Ordering::Relaxed));
    let mut byte = [0];
    let read = inbound.stream.read(&mut byte);
    tokio::pin!(read);
    assert!(futures::poll!(&mut read).is_pending());
    assert_eq!(drain_started.elapsed(), before_deadline);

    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(read.await.is_err());
    assert_eq!(drain_started.elapsed(), SHUTDOWN_DRAIN_TIMEOUT);
}

pub(super) async fn dropping() {
    let (mut client, mut server) = pair().await;
    let driver = server.driver.clone();
    let location = crate::address::NetLocation::from_str("example.com:443", None).unwrap();
    let mut stream = client.open_tcp(&location).await.unwrap();
    stream.write_all(b"probe").await.unwrap();
    stream.flush().await.unwrap();
    let accepting = timeout(Duration::from_secs(1), server.accept());
    let inbound = accepting.await.unwrap().unwrap();
    drop(server);
    timeout(Duration::from_secs(1), async {
        while !driver.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(inbound);
    drop(stream);
}
async fn pair() -> (H2MuxClientSession, H2MuxServerSession) {
    let (client, server) = tokio::io::duplex(65536);
    let options = H2MuxOptions::default();
    let (client, server) = tokio::join!(
        H2MuxClientSession::new(client, &options),
        server_fixture(server),
    );
    (client.unwrap(), server.unwrap())
}
