use super::*;
use crate::xhttp::{
    carrier::{Carrier, Reservation},
    stream::Reader,
};
use bytes::Buf;
use tokio_util::sync::CancellationToken as Token;
async fn h3_peer(limit: u32) -> (Arc<Carrier>, Driver, quinn::Endpoint) {
    let (outgoing, incoming, server) = quic_pair(limit).await;
    let carrier = crate::xhttp::carrier::Carrier::quic(outgoing, 8192)
        .await
        .unwrap();
    let driver = h3::server::builder()
        .build(h3_quinn::Connection::new(incoming))
        .await
        .unwrap();
    (carrier, driver, server)
}

fn small_memory() -> Memory {
    Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024))
}
async fn request(
    carrier: &Arc<Carrier>,
    request: Request<Body>,
    memory: Memory,
    tasks: &Tasks,
) -> Reader {
    carrier
        .request(request, memory, tasks, Duration::from_secs(1))
        .await
        .unwrap()
        .into_body()
}
pub(super) async fn reservations() {
    tokio::time::timeout(Duration::from_secs(5), reservation_case())
        .await
        .unwrap();
}
async fn reservation_case() {
    let (carrier, driver, _endpoint) = h3_peer(1).await;
    let reservation = carrier.try_reserve().unwrap().unwrap();
    assert!(carrier.try_reserve().unwrap().is_none());
    let seen = Arc::new(AtomicUsize::new(0));
    let requests = seen.clone();
    let tasks = Tasks::new();
    tasks.spawn(count_requests(driver, requests));
    drop(reservation);
    let reservation = tokio::time::timeout(Duration::from_secs(1), carrier.reserve())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 0);
    reserved(&carrier, reservation, &tasks).await;
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    assert!(!carrier.closed());
}
async fn count_requests(mut driver: Driver, requests: Arc<AtomicUsize>) {
    while let Ok(Some(resolver)) = driver.accept().await {
        if let Ok((_, mut stream)) = resolver.resolve_request().await {
            requests.fetch_add(1, Ordering::Relaxed);
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        }
    }
}
async fn reserved(carrier: &Arc<Carrier>, reservation: Reservation, tasks: &Tasks) {
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let mut response = carrier
        .request_reserved(
            Request::get("https://localhost/")
                .body(Body::Empty)
                .unwrap(),
            memory,
            tasks,
            crate::xhttp::carrier::Timeouts::headers(Duration::from_secs(1)).reserved(reservation),
        )
        .await
        .unwrap()
        .into_body();
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
}
pub(super) async fn empty() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for payload in [b"".as_slice(), b"tail".as_slice()] {
            for trailers in [false, true] {
                empty_case(payload, trailers).await;
            }
        }
    })
    .await
    .unwrap();
}
fn data(payload: &'static [u8]) -> [Bytes; 4] {
    [
        Bytes::new(),
        Bytes::new(),
        Bytes::from_static(payload),
        Bytes::new(),
    ]
}
async fn empty_case(payload: &'static [u8], trailers: bool) {
    let (carrier, driver, _endpoint) = h3_peer(1).await;
    let tasks = Tasks::new();
    let (received, receipt) = tokio::sync::oneshot::channel();
    tasks.spawn(reply(driver, received, payload, trailers));
    let post = Request::post("https://localhost/")
        .body(Body::Chunks(data(payload).into()))
        .unwrap();
    let mut response = request(&carrier, post, small_memory(), &tasks).await;
    assert_eq!(receipt.await.unwrap(), payload);
    let mut response_body = Vec::new();
    response.read_to_end(&mut response_body).await.unwrap();
    assert_eq!(response_body, payload);
}

async fn reply(
    mut driver: Driver,
    received: tokio::sync::oneshot::Sender<Vec<u8>>,
    payload: &'static [u8],
    trailers: bool,
) {
    let resolver = driver.accept().await.unwrap().unwrap();
    let (_, mut stream) = resolver.resolve_request().await.unwrap();
    let mut request_body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        request_body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    received.send(request_body).unwrap();
    stream.send_response(Response::new(())).await.unwrap();
    for data in data(payload) {
        stream.send_data(data).await.unwrap();
    }
    finish(&mut stream, trailers).await;
    let _ = driver.accept().await;
}
async fn finish(stream: &mut H3Stream, trailers: bool) {
    if trailers {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", "done".parse().unwrap());
        stream.send_trailers(headers).await.unwrap();
    } else {
        stream.finish().await.unwrap();
    }
}
pub(super) async fn goaway() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (carrier, driver, _endpoint) = h3_peer(2).await;
        let release = tokio_util::sync::CancellationToken::new();
        let released = release.clone();
        let tasks = Tasks::new();
        tasks.spawn(goaway_peer(driver, released));
        let get = Request::get("https://localhost/")
            .body(Body::Empty)
            .unwrap();
        let mut response = request(&carrier, get, small_memory(), &tasks).await;
        check_tail(&mut response, &carrier, release).await;
    })
    .await
    .unwrap();
}
async fn check_tail(response: &mut Reader, carrier: &Arc<Carrier>, release: Token) {
    let mut head = [0; 4];
    response.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"head");
    while !carrier.closed() {
        tokio::task::yield_now().await;
    }
    assert!(carrier.try_reserve().unwrap().is_none());
    release.cancel();
    let mut tail = Vec::new();
    response.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"tail");
}
async fn goaway_peer(mut driver: Driver, released: Token) {
    let resolver = driver.accept().await.unwrap().unwrap();
    let (_, mut stream) = resolver.resolve_request().await.unwrap();
    stream.send_response(Response::new(())).await.unwrap();
    stream.send_data(Bytes::from_static(b"head")).await.unwrap();
    driver.shutdown(0).await.unwrap();
    tokio::select! {
        _ = driver.accept() => panic!("connection ended before its response tail"),
        _ = released.cancelled() => {},
    }
    stream.send_data(Bytes::from_static(b"tail")).await.unwrap();
    stream.finish().await.unwrap();
    let _ = driver.accept().await;
}
pub(super) async fn stop() {
    let (carrier, driver, _endpoint) = h3_peer(2).await;
    let peer = Tasks::new();
    peer.spawn(stop_peer(driver));
    let tasks = Tasks::new();
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let (_writer, reader) = pipe(memory.clone());
    let post = Request::post("https://localhost/")
        .body(Body::stream(reader))
        .unwrap();
    let _response = request(&carrier, post, memory, &tasks).await;
    tokio::time::timeout(Duration::from_secs(12), tasks.cancel.cancelled())
        .await
        .unwrap();
    assert!(!carrier.closed());
}
async fn stop_peer(mut driver: Driver) {
    let resolver = driver.accept().await.unwrap().unwrap();
    let (_, stream) = resolver.resolve_request().await.unwrap();
    let (mut send, mut receive) = stream.split();
    send.send_response(Response::new(())).await.unwrap();
    receive.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    let _send = send;
    let _ = driver.accept().await;
}
pub(super) async fn timeout() {
    tokio::time::timeout(Duration::from_secs(5), timeout_case())
        .await
        .unwrap();
}
async fn timeout_case() {
    let (carrier, driver, _endpoint) = h3_peer(2).await;
    let seen = Arc::new(AtomicUsize::new(0));
    let received = seen.clone();
    let peer = Tasks::new();
    peer.spawn(unanswered(driver, received));
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let tasks = Tasks::new();
    expired(&carrier, &tasks, &memory).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    let get = Request::get("https://localhost/new")
        .body(Body::Empty)
        .unwrap();
    let mut response = request(&carrier, get, memory, &tasks).await;
    assert_eq!(response.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(seen.load(Ordering::Relaxed), 2);
}
async fn expired(carrier: &Arc<Carrier>, tasks: &Tasks, memory: &Memory) {
    let error = carrier
        .request(
            Request::post("https://localhost/packet/0")
                .body(Body::Empty)
                .unwrap(),
            memory.clone(),
            tasks,
            Duration::from_millis(100),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
async fn unanswered(mut driver: Driver, received: Arc<AtomicUsize>) {
    let mut unanswered = None;
    while let Ok(Some(resolver)) = driver.accept().await {
        let (_, mut stream) = resolver.resolve_request().await.unwrap();
        if received.fetch_add(1, Ordering::Relaxed) == 0 {
            unanswered = Some(stream);
        } else {
            unanswered.take();
            stream.send_response(Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        }
    }
}
