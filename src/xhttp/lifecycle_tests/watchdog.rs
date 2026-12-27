use super::*;
use crate::xhttp::{
    carrier::{Carrier, Timeouts},
    stream::Reader,
};
use tokio::{io::DuplexStream, time::Instant};
type Post = tokio::task::JoinHandle<io::Result<Response<Reader>>>;
type Exchange = (Request<h2::RecvStream>, Respond);
type Requests = tokio::sync::mpsc::UnboundedReceiver<Exchange>;
async fn send(
    carrier: Arc<Carrier>,
    tasks: Arc<Tasks>,
    request: Request<Body>,
    memory: Memory,
    timeouts: Timeouts,
) -> Post {
    let reservation = carrier.reserve().await.unwrap();
    tokio::spawn(async move {
        carrier
            .request_reserved(request, memory, &tasks, timeouts.reserved(reservation))
            .await
    })
}
async fn headers(peer: &mut DuplexStream) -> Vec<u8> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(peer.read_u8().await.unwrap());
    }
    headers
}
fn timeout() -> Timeouts {
    Timeouts::packet(Duration::from_millis(100), Duration::from_secs(1))
}
pub(super) async fn h1() {
    for stalled in [false, true] {
        h1_case(stalled).await;
    }
}
async fn h1_case(stalled: bool) {
    let (client, mut peer) = tokio::io::duplex(4096);
    let carrier = Carrier::tcp(Box::new(client), XhttpVersion::H1, 8192)
        .await
        .unwrap();
    let budget = Arc::new(Budget::new(Some(128 * 1024)));
    let memory = Memory::new(budget.clone(), Some(128 * 1024));
    let tasks = Arc::new(Tasks::new());
    let request = h1_packet(&memory);
    let post = send(carrier.clone(), tasks.clone(), request, memory, timeout()).await;
    h1_exchange(&mut peer, post, &carrier, stalled).await;
    tokio::task::yield_now().await;
    assert_eq!(budget.snapshot().active, 0);
}
fn h1_packet(memory: &Memory) -> Request<Body> {
    let chunks = (0..64)
        .map(|_| memory.copy(&[b'x'; 1024]).unwrap())
        .collect();
    Request::post("http://localhost/packet/0")
        .body(Body::Chunks(chunks))
        .unwrap()
}
async fn h1_exchange(peer: &mut DuplexStream, post: Post, carrier: &Carrier, stalled: bool) {
    let headers = headers(peer).await;
    assert!(
        String::from_utf8(headers)
            .unwrap()
            .to_ascii_lowercase()
            .contains("content-length: 65536")
    );
    if stalled {
        ack(peer).await;
    }
    let started = Instant::now();
    read_h1(peer, &post, stalled).await;
    if stalled {
        h1_stall(peer, post, carrier, started).await;
    } else {
        h1_success(peer, post).await;
    }
}
async fn ack(peer: &mut DuplexStream) {
    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
}
async fn read_h1(peer: &mut DuplexStream, post: &Post, stalled: bool) {
    for _ in 0..if stalled { 32 } else { 64 } {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut bytes = [0; 1024];
        peer.read_exact(&mut bytes).await.unwrap();
        assert!(bytes.iter().all(|byte| *byte == b'x'));
        assert!(!post.is_finished());
    }
}
async fn h1_stall(peer: &mut DuplexStream, post: Post, carrier: &Carrier, started: Instant) {
    let error = post.await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() > Duration::from_secs(3));
    assert!(carrier.closed());
    let mut tail = Vec::new();
    peer.read_to_end(&mut tail).await.unwrap();
    assert!(
        tail.iter().all(|byte| *byte == b'x'),
        "request must not replay"
    );
}
async fn h1_success(peer: &mut DuplexStream, post: Post) {
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(
        !post.is_finished(),
        "FIN disarms the packet timer, not just the header timer"
    );
    ack(peer).await;
    let mut response = post.await.unwrap().unwrap().into_body();
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
}
pub(super) async fn abandoned() {
    for status in [200, 413] {
        abandon(status).await;
    }
}
async fn abandon(status: u16) {
    let (client, peer) = tokio::io::duplex(1024);
    let carrier = Carrier::tcp(Box::new(client), XhttpVersion::H1, 8192)
        .await
        .unwrap();
    let memory = Memory::new(Arc::new(Budget::new(Some(128 * 1024))), Some(128 * 1024));
    let tasks = Arc::new(Tasks::new());
    let request = abandoned_request(&memory);
    let post = send(
        carrier.clone(),
        tasks.clone(),
        request,
        memory,
        Timeouts::packet(Duration::from_secs(1), Duration::from_secs(300)),
    )
    .await;
    reject(peer, post, status).await;
    assert!(carrier.closed());
}
fn abandoned_request(memory: &Memory) -> Request<Body> {
    let chunks = (0..4)
        .map(|_| memory.copy(&[0; 16 * 1024]).unwrap())
        .collect();
    Request::post("http://localhost/packet/0")
        .body(Body::Chunks(chunks))
        .unwrap()
}
async fn reject(mut peer: DuplexStream, post: Post, status: u16) {
    headers(&mut peer).await;
    peer.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n").as_bytes())
        .await
        .unwrap();
    if status == 200 {
        drop(peer);
    }
    let error = tokio::time::timeout(Duration::from_secs(1), post)
        .await
        .unwrap()
        .unwrap()
        .err()
        .unwrap();
    assert_ne!(error.kind(), io::ErrorKind::TimedOut);
    if status == 413 {
        assert!(error.to_string().contains("413"));
    }
}
pub(super) async fn fin() {
    let (client, mut peer) = tokio::io::duplex(4096);
    let tasks = Tasks::new();
    let (mut sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        connection.await.unwrap();
    });
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let (_response, send) = sender.send_request(packet(), false).unwrap();
    tasks.spawn(send_h2(send));
    tokio::time::timeout(Duration::from_secs(2), read_frames(&mut peer))
        .await
        .unwrap();
}
fn packet() -> Request<()> {
    Request::post("https://localhost/packet/0")
        .header("content-length", 2048)
        .body(())
        .unwrap()
}
async fn send_h2(send: h2::SendStream<Bytes>) {
    crate::xhttp::carrier::send_h2(
        Body::Chunks(vec![Bytes::from(vec![42; 1024]), Bytes::from(vec![42; 1024])].into()),
        send,
    )
    .await
    .unwrap();
}
async fn read_frames(peer: &mut DuplexStream) {
    let mut received = 0;
    loop {
        let mut header = [0; 9];
        peer.read_exact(&mut header).await.unwrap();
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut payload = vec![0; length];
        peer.read_exact(&mut payload).await.unwrap();
        if header[3] == 0 {
            assert!(payload.iter().all(|byte| *byte == 42));
            received += length;
            if received == 2048 {
                assert_ne!(header[4] & 1, 0, "final DATA must carry END_STREAM");
                break;
            }
        }
    }
}
pub(super) async fn h2() {
    for stalled in [false, true] {
        h2_case(stalled).await;
    }
}
async fn h2_case(stalled: bool) {
    let (client, peer) = tokio::io::duplex(4096);
    let server_tasks = Tasks::new();
    let (requests, mut received) = tokio::sync::mpsc::unbounded_channel();
    server_tasks.spawn(serve(peer, requests));
    let carrier = Carrier::tcp(Box::new(client), XhttpVersion::H2, 8192)
        .await
        .unwrap();
    let tasks = Arc::new(Tasks::new());
    let budget = Arc::new(Budget::new(Some(128 * 1024)));
    let memory = Memory::new(budget.clone(), Some(128 * 1024));
    let request = h2_packet(&memory);
    let post = send(carrier.clone(), tasks.clone(), request, memory, timeout()).await;
    let (request, respond) = received.recv().await.unwrap();
    exchange(request.into_body(), respond, post, stalled).await;
    tokio::task::yield_now().await;
    assert!(received.try_recv().is_err(), "request must not replay");
    assert_eq!(budget.snapshot().active, 0);
    probe(&carrier, &mut received, &budget).await;
}
async fn serve(peer: DuplexStream, requests: tokio::sync::mpsc::UnboundedSender<Exchange>) {
    let mut connection: h2::server::Connection<_, Bytes> = h2::server::Builder::new()
        .initial_window_size(1024)
        .handshake(peer)
        .await
        .unwrap();
    while let Some(request) = connection.accept().await {
        requests.send(request.unwrap()).unwrap();
    }
}
fn h2_packet(memory: &Memory) -> Request<Body> {
    let chunks = (0..4)
        .map(|_| memory.copy(&[b'x'; 16 * 1024]).unwrap())
        .collect();
    Request::post("https://localhost/packet/0")
        .body(Body::Chunks(chunks))
        .unwrap()
}
async fn exchange(mut body: h2::RecvStream, mut respond: Respond, post: Post, stalled: bool) {
    if stalled {
        respond.send_response(Response::new(()), true).unwrap();
    }
    let started = tokio::time::Instant::now();
    read_h2(&mut body, &post, stalled).await;
    if stalled {
        stall(&mut body, post, started).await;
    } else {
        success(&mut body, post, respond).await;
    }
}
async fn read_h2(body: &mut h2::RecvStream, post: &Post, stalled: bool) {
    let mut total = 0;
    while total < if stalled { 32 * 1024 } else { 64 * 1024 } {
        let data = body.data().await.unwrap().unwrap();
        assert!(data.iter().all(|byte| *byte == b'x'));
        total += data.len();
        tokio::time::sleep(Duration::from_millis(100)).await;
        body.flow_control().release_capacity(data.len()).unwrap();
        assert!(!post.is_finished());
    }
}
async fn stall(body: &mut h2::RecvStream, post: Post, started: Instant) {
    let error = post.await.unwrap().err().unwrap();
    assert_eq!(
        error.kind(),
        io::ErrorKind::TimedOut,
        "early response must not disarm upload watchdog"
    );
    assert!(started.elapsed() > Duration::from_secs(3));
    while let Some(data) = body.data().await {
        if let Err(error) = data {
            assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
            break;
        }
    }
}
async fn success(body: &mut h2::RecvStream, post: Post, mut respond: Respond) {
    while let Some(data) = body.data().await {
        assert!(data.unwrap().is_empty());
    }
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(!post.is_finished());
    respond.send_response(Response::new(()), true).unwrap();
    let mut response = post.await.unwrap().unwrap().into_body();
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
}

async fn probe(carrier: &Arc<Carrier>, received: &mut Requests, budget: &Arc<Budget>) {
    let fresh = Tasks::new();
    let memory = Memory::new(budget.clone(), Some(128 * 1024));
    let probe = carrier.request(
        Request::get("https://localhost/probe")
            .body(Body::Empty)
            .unwrap(),
        memory,
        &fresh,
        Duration::from_secs(1),
    );
    let reply = async {
        let (_, mut respond) = received.recv().await.unwrap();
        respond.send_response(Response::new(()), true).unwrap();
    };
    let (response, ()) = tokio::join!(probe, reply);
    let mut reader = response.unwrap().into_body();
    assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0);
}
