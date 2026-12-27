use super::*;
use crate::xhttp::{
    carrier::{Carrier, Timeouts},
    stream::Reader,
};
use tokio_util::sync::CancellationToken as Token;
type Exchange = (Request<()>, H3Stream);
type Requests = tokio::sync::mpsc::UnboundedReceiver<Exchange>;
type Post = tokio::task::JoinHandle<io::Result<Response<Reader>>>;
type Seen = tokio::sync::mpsc::Sender<Option<u64>>;
pub(super) async fn quic_pair_with_window(limit: u32, window: Option<u32>) -> Pair {
    let (server, roots) = server(limit, window);
    let client = Arc::new(client_endpoint(roots));
    let address = ([127, 0, 0, 1], server.local_addr().unwrap().port()).into();
    let (outgoing, incoming) = tokio::join!(client.connect(address, "localhost").unwrap(), async {
        server.accept().await.unwrap().await.unwrap()
    });
    (
        crate::tcp::carrier_dialer::QuicCarrier {
            connection: outgoing.unwrap(),
            _endpoint: client,
        },
        incoming,
        server,
    )
}
fn server(limit: u32, window: Option<u32>) -> (quinn::Endpoint, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut server_config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    Arc::get_mut(&mut server_config.transport)
        .unwrap()
        .max_concurrent_bidi_streams(limit.into());
    if let Some(window) = window {
        Arc::get_mut(&mut server_config.transport)
            .unwrap()
            .stream_receive_window(window.into());
    }
    let server = quinn::Endpoint::server(server_config, "0.0.0.0:0".parse().unwrap()).unwrap();
    (server, roots)
}
fn client_endpoint(roots: rustls::RootCertStore) -> crate::quic_endpoint::QuicEndpoint {
    let mut client = crate::quic_endpoint::QuicEndpoint::new(
        None,
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        0,
        crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    client
}
async fn varint(stream: &mut quinn::RecvStream) -> u64 {
    let first = stream.read_u8().await.unwrap();
    let mut value = u64::from(first & 0x3f);
    for _ in 1..(1 << (first >> 6)) {
        value = (value << 8) | u64::from(stream.read_u8().await.unwrap());
    }
    value
}
pub(super) async fn fin() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (outgoing, incoming, _endpoint) = quic_pair(1).await;
        let carrier = crate::xhttp::carrier::Carrier::quic(outgoing, 8192)
            .await
            .unwrap();
        let tasks = Arc::new(Tasks::new());
        let memory = Memory::new(Arc::new(Budget::new(Some(4096))), Some(4096));
        let reservation = carrier.reserve().await.unwrap();
        let workers = tasks.clone();
        tasks.spawn(final_packet(carrier, workers, memory, reservation));
        let (_response, request) = incoming.accept_bi().await.unwrap();
        check_frames(request).await;
        tasks.cancel.cancel();
    })
    .await
    .unwrap();
}
async fn check_frames(mut request: quinn::RecvStream) {
    assert_eq!(varint(&mut request).await, 1, "HEADERS");
    let mut headers = vec![0; varint(&mut request).await as usize];
    request.read_exact(&mut headers).await.unwrap();
    assert_eq!(varint(&mut request).await, 0, "DATA");
    assert_eq!(varint(&mut request).await, 1024);
    let mut payload = [0; 1024];
    request.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, [42; 1024]);
    let tail = request.read_to_end(1024).await.unwrap();
    assert!(tail.is_empty(), "post-payload HTTP/3 frames: {tail:?}");
}

async fn final_packet(
    carrier: Arc<Carrier>,
    workers: Arc<Tasks>,
    memory: Memory,
    reservation: crate::xhttp::carrier::Reservation,
) {
    let _ = carrier
        .request_reserved(
            Request::post("https://localhost/packet/0")
                .header("content-length", 1024)
                .body(Body::Chunks([Bytes::from(vec![42; 1024])].into()))
                .unwrap(),
            memory,
            &workers,
            crate::xhttp::carrier::Timeouts::packet(Duration::from_secs(1), Duration::from_secs(1))
                .reserved(reservation),
        )
        .await;
}
pub(super) async fn ack() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for stalled in [false, true] {
            ack_case(stalled).await;
        }
    })
    .await
    .unwrap();
}
async fn ack_case(stalled: bool) {
    let (outgoing, incoming, _endpoint) = quic_pair_with_window(2, Some(8192)).await;
    let carrier = Carrier::quic(outgoing, 8192).await.unwrap();
    let driver: h3::server::Connection<_, Bytes> = h3::server::builder()
        .build(h3_quinn::Connection::new(incoming))
        .await
        .unwrap();
    let server_tasks = Tasks::new();
    let mut received = serve(driver, &server_tasks);
    let tasks = Arc::new(Tasks::new());
    let budget = Arc::new(Budget::new(Some(256 * 1024)));
    let memory = Memory::new(budget.clone(), Some(256 * 1024));
    let post = send(&carrier, &tasks, memory).await;
    let (_, mut stream) = received.recv().await.unwrap();
    exchange(&mut stream, post, stalled).await;
    tokio::task::yield_now().await;
    assert!(received.try_recv().is_err(), "request must not replay");
    assert_eq!(budget.snapshot().active, 0);
    probe(&carrier, &mut received, &budget).await;
}
fn serve(mut driver: Driver, server_tasks: &Tasks) -> Requests {
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    server_tasks.spawn(async move {
        while let Ok(Some(resolver)) = driver.accept().await {
            requests
                .send(resolver.resolve_request().await.unwrap())
                .ok()
                .unwrap();
        }
    });
    received
}
async fn send(carrier: &Arc<Carrier>, tasks: &Arc<Tasks>, memory: Memory) -> Post {
    let chunks = (0..8)
        .map(|_| memory.copy(&[b'x'; 16 * 1024]).unwrap())
        .collect();
    let request = Request::post("https://localhost/packet/0")
        .body(Body::Chunks(chunks))
        .unwrap();
    let reservation = carrier.reserve().await.unwrap();
    let tasks = tasks.clone();
    let carrier = carrier.clone();
    let timeout = Duration::from_secs(1);
    let timeouts = Timeouts::packet(timeout, timeout).reserved(reservation);
    tokio::spawn(async move {
        carrier
            .request_reserved(request, memory, &tasks, timeouts)
            .await
    })
}
async fn finish_post(stream: &mut H3Stream, post: Post) {
    assert!(stream.recv_data().await.unwrap().is_none());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(!post.is_finished());
    stream.send_response(Response::new(())).await.unwrap();
    stream.finish().await.unwrap();
    let mut response = post.await.unwrap().unwrap().into_body();
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
}
async fn exchange(stream: &mut H3Stream, post: Post, stalled: bool) {
    if stalled {
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    }
    consume(stream, &post, stalled).await;
    if stalled {
        let error = post.await.unwrap().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        while stream.recv_data().await.is_ok_and(|data| data.is_some()) {}
    } else {
        finish_post(stream, post).await;
    }
}
async fn consume(stream: &mut H3Stream, post: &Post, stalled: bool) {
    let started = tokio::time::Instant::now();
    let mut total = 0;
    while total < if stalled { 64 * 1024 } else { 128 * 1024 } {
        use bytes::Buf;
        let data = stream.recv_data().await.unwrap().unwrap();
        assert!(data.chunk().iter().all(|byte| *byte == b'x'));
        total += data.remaining();
        let paced = Duration::from_secs_f64(total as f64 / (32.0 * 1024.0));
        tokio::time::sleep_until(started + paced).await;
        assert!(!post.is_finished(), "stalled={stalled}, received={total}");
    }
    assert!(started.elapsed() > Duration::from_secs(1));
}
async fn probe(carrier: &Arc<Carrier>, received: &mut Requests, budget: &Arc<Budget>) {
    let fresh = Tasks::new();
    let memory = Memory::new(budget.clone(), Some(256 * 1024));
    let probe = carrier.request(
        Request::get("https://localhost/probe")
            .body(Body::Empty)
            .unwrap(),
        memory,
        &fresh,
        Duration::from_secs(1),
    );
    let reply = async {
        let (_, mut stream) = received.recv().await.unwrap();
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
    };
    let (response, ()) = tokio::join!(probe, reply);
    let mut response = response.unwrap().into_body();
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
}
struct Stalled {
    first: parking_lot::Mutex<Option<crate::tcp::carrier_dialer::QuicCarrier>>,
    key: RouteKey,
    opened: tokio::sync::Notify,
}
impl std::fmt::Debug for Stalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stalled").finish_non_exhaustive()
    }
}
#[async_trait]
impl CarrierDialer for Stalled {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }
    async fn open_quic(&self) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
        if let Some(first) = self.first.lock().take() {
            return Ok(first);
        }
        self.opened.notify_one();
        std::future::pending().await
    }
}
pub(super) async fn stalled() {
    tokio::time::timeout(Duration::from_secs(5), stalled_case())
        .await
        .unwrap();
}
async fn stalled_case() {
    let (outgoing, incoming, _endpoint) = quic_pair(3).await;
    let dialer = Arc::new(Stalled {
        first: parking_lot::Mutex::new(Some(outgoing)),
        key: RouteKey(vec![1]),
        opened: tokio::sync::Notify::new(),
    });
    let acknowledge = tokio_util::sync::CancellationToken::new();
    let reject = tokio_util::sync::CancellationToken::new();
    let ack = acknowledge.clone();
    let failure = reject.clone();
    let (seen, requests) = tokio::sync::mpsc::channel(3);
    let peer = Tasks::new();
    peer.spawn(handle(incoming, ack, failure, seen));
    drive(dialer, requests, acknowledge, reject).await;
}
async fn handle(incoming: quinn::Connection, ack: Token, failure: Token, seen: Seen) {
    let mut driver: h3::server::Connection<_, Bytes> = h3::server::builder()
        .build(h3_quinn::Connection::new(incoming))
        .await
        .unwrap();
    let mut handlers = tokio::task::JoinSet::new();
    while let Ok(Some(resolver)) = driver.accept().await {
        let ack = ack.clone();
        let failure = failure.clone();
        let seen = seen.clone();
        handlers.spawn(async move {
            let Ok((request, stream)) = resolver.resolve_request().await else {
                return;
            };
            respond(request, stream, seen, ack, failure).await;
        });
    }
}
async fn respond(request: Request<()>, stream: H3Stream, seen: Seen, ack: Token, failure: Token) {
    let (mut send, receive) = stream.split();
    let status = status(&request, seen, ack, failure).await;
    send.send_response(Response::builder().status(status).body(()).unwrap())
        .await
        .unwrap();
    if request.method() != http::Method::GET {
        send.finish().await.unwrap();
    }
    // Unread upload bodies keep the peer's three bidi streams occupied.
    let _receive = receive;
    let _send = send;
    std::future::pending::<()>().await;
}
async fn status(request: &Request<()>, seen: Seen, ack: Token, failure: Token) -> http::StatusCode {
    if request.method() == http::Method::GET {
        seen.send(None).await.unwrap();
        http::StatusCode::OK
    } else {
        let sequence = request.uri().path().rsplit('/').next().unwrap();
        let sequence = sequence.parse::<u64>().unwrap();
        seen.send(Some(sequence)).await.unwrap();
        if sequence == 0 {
            ack.cancelled().await;
            http::StatusCode::OK
        } else {
            failure.cancelled().await;
            http::StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}
fn stalled_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":1,"pool":{"max_connections":2},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H3, XhttpMode::PacketUp)
}
async fn drive(
    dialer: Arc<Stalled>,
    mut requests: tokio::sync::mpsc::Receiver<Option<u64>>,
    acknowledge: Token,
    reject: Token,
) {
    let client = stalled_client();
    let mut stream = client.open(dialer.clone()).await.unwrap();
    assert_eq!(requests.recv().await.unwrap(), None);
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(b"a").await.unwrap();
    assert_eq!(requests.recv().await.unwrap(), Some(0));
    stream.write_all(b"b").await.unwrap();
    assert_eq!(requests.recv().await.unwrap(), Some(1));
    acknowledge.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(b"c").await.unwrap();
    dialer.opened.notified().await;
    reject.cancel();
    assert_unblocked(&mut stream).await;
}
async fn assert_unblocked(stream: &mut crate::xhttp::stream::Stream) {
    let error = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0; 1]))
        .await
        .expect("packet acknowledgement was blocked by an unrelated dial")
        .unwrap_err();
    assert!(error.to_string().contains("500"), "{error}");
}
