use super::*;
use crate::xhttp::stream::Stream;
use tokio::sync::mpsc::{Receiver, Sender, UnboundedReceiver, UnboundedSender};
use tokio_util::sync::CancellationToken as Token;
type Download = h2::SendStream<Bytes>;
type Responses = UnboundedReceiver<Download>;
pub(super) async fn waiting() {
    tokio::time::timeout(Duration::from_secs(5), waiting_case())
        .await
        .unwrap();
}
async fn waiting_case() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(8);
    let release = tokio_util::sync::CancellationToken::new();
    let released = release.clone();
    tasks.spawn(listen_h1(listener, seen, released));
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes": 1024,
        "sc_min_posts_interval_ms": 1,
        "pool": {"max_h1_connections": 4},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp);
    let dialer = dial(address, 1);
    check_waiting(client, dialer, received, release).await;
}
async fn assert_waiting(received: &mut Receiver<Bytes>) {
    assert_eq!(received.recv().await.unwrap().as_ref(), &[1; 1024]);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err()
    );
}
async fn check_waiting(
    client: Arc<Client>,
    dialer: Arc<Dialer>,
    mut received: Receiver<Bytes>,
    release: Token,
) {
    let mut first = client.open(dialer.clone()).await.unwrap();
    first.write_all(&[1; 3072]).await.unwrap();
    assert_waiting(&mut received).await;
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
    let mut second = client.open(dialer.clone()).await.unwrap();
    second.write_all(&[2; 1024]).await.unwrap();
    assert_eq!(received.recv().await.unwrap().as_ref(), &[2; 1024]);
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 4);
    release.cancel();
    tokio::try_join!(first.shutdown(), second.shutdown()).unwrap();
    for _ in 0..2 {
        assert_eq!(received.recv().await.unwrap().as_ref(), &[1; 1024]);
    }
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 4);
}
async fn listen_h1(listener: Listener, seen: Sender<Bytes>, released: Token) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let seen = seen.clone();
        let released = released.clone();
        connections.spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                answer(request, seen.clone(), released.clone())
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                .await;
        });
    }
}
async fn answer(
    request: Request<hyper::body::Incoming>,
    seen: Sender<Bytes>,
    released: Token,
) -> io::Result<Response<Body>> {
    if request.method() == http::Method::GET {
        let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
        let (writer, reader) = pipe(memory);
        return Ok::<_, io::Error>(Response::new(Body::stream(reader).with_guard(writer)));
    }
    let data = request.into_body().collect().await.unwrap().to_bytes();
    seen.send(data).await.unwrap();
    released.cancelled().await;
    Ok(Response::new(Body::Empty))
}
async fn h2_download_peer(mode: XhttpMode) -> (SocketAddr, Responses, Tasks) {
    let (listener, address) = listen().await;
    let (send, received) = tokio::sync::mpsc::unbounded_channel();
    let tasks = Tasks::new();
    tasks.spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let send = send.clone();
            connections.spawn(serve(socket, send, mode));
        }
    });
    (address, received, tasks)
}
async fn serve(socket: tokio::net::TcpStream, send: UnboundedSender<Download>, mode: XhttpMode) {
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut uploads = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET || mode == XhttpMode::StreamOne {
            let body = respond.send_response(Response::new(()), false).unwrap();
            if send.send(body).is_err() {
                break;
            }
        } else {
            uploads.spawn(upload(request, respond));
        }
    }
}
async fn upload(request: Request<h2::RecvStream>, mut respond: Respond) {
    let mut body = request.into_body();
    while let Some(Ok(bytes)) = body.data().await {
        body.flow_control().release_capacity(bytes.len()).unwrap();
    }
    let _ = respond.send_response(Response::new(()), true);
}
pub(super) async fn paused() {
    for mode in [
        XhttpMode::PacketUp,
        XhttpMode::StreamUp,
        XhttpMode::StreamOne,
    ] {
        tokio::time::timeout(Duration::from_secs(10), pause(mode))
            .await
            .unwrap();
    }
}
async fn pause(mode: XhttpMode) {
    let (address, mut responses, _peer) = h2_download_peer(mode).await;
    let config = serde_json::from_value(serde_json::json!({
        "pool": {"max_connections": 1, "h2_receive_admission": true}, "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, mode);
    let dialer = dial(address, 1);
    let mut paused = Vec::new();
    let mut senders = Vec::new();
    for _ in 0..15 {
        paused.push(client.open(dialer.clone()).await.unwrap());
        let mut send = responses.recv().await.unwrap();
        fill(&mut send).await;
        senders.push(send);
    }
    probe(client, dialer, &mut responses).await;
}
async fn fill(send: &mut Download) {
    let mut data = Bytes::from(vec![42; 4 * 1024 * 1024]);
    // Sends a full stream window using assigned credit, without a timing guess.
    send.reserve_capacity(data.len());
    while !data.is_empty() {
        let capacity = if send.capacity() == 0 {
            futures::future::poll_fn(|cx| send.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap()
        } else {
            send.capacity()
        };
        send.send_data(data.split_to(capacity.min(data.len())), false)
            .unwrap();
    }
}
async fn probe(client: Arc<Client>, dialer: Arc<Dialer>, responses: &mut Responses) {
    let mut probe = client.open(dialer.clone()).await.unwrap();
    let mut send = responses.recv().await.unwrap();
    send.send_data(Bytes::from_static(b"ok"), false).unwrap();
    let mut reply = [0; 2];
    probe.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
    assert!(client.open(dialer.clone()).await.is_err());
}
pub(super) async fn opt_in() {
    tokio::time::timeout(Duration::from_secs(5), opt_case())
        .await
        .unwrap();
}
async fn opt_case() {
    let (address, mut responses, _peer) = h2_download_peer(XhttpMode::StreamOne).await;
    let config = serde_json::from_value(serde_json::json!({
        "limits": {"max_buffered_bytes": 1048576},
        "pool": {"max_connections": 1}, "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::StreamOne);
    let dialer = dial(address, 1);
    let mut streams = Vec::new();
    let mut senders = Vec::new();
    for _ in 0..20 {
        streams.push(client.open(dialer.clone()).await.unwrap());
        senders.push(responses.recv().await.unwrap());
    }
    check_last(&mut senders, &mut streams).await;
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
}
async fn check_last(senders: &mut [Download], streams: &mut [Stream]) {
    senders
        .last_mut()
        .unwrap()
        .send_data(Bytes::from_static(b"ok"), false)
        .unwrap();
    let mut reply = [0; 2];
    streams
        .last_mut()
        .unwrap()
        .read_exact(&mut reply)
        .await
        .unwrap();
    assert_eq!(&reply, b"ok");
}
pub(super) async fn spills() {
    for mode in [
        XhttpMode::PacketUp,
        XhttpMode::StreamUp,
        XhttpMode::StreamOne,
    ] {
        tokio::time::timeout(Duration::from_secs(5), spill_case(mode))
            .await
            .unwrap();
    }
}
async fn spill_case(mode: XhttpMode) {
    let (address, mut responses, _peer) = h2_download_peer(mode).await;
    let config = serde_json::from_value(serde_json::json!({
        "limits": {"h2_stream_window_bytes": 65535, "h2_connection_window_bytes": 65535},
        "sc_min_posts_interval_ms": 1,
        "pool": {"max_connections": 2, "h2_receive_admission": true}, "protocol": {"type": "socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, mode);
    let dialer = dial(address, 1);
    spill(client, dialer, &mut responses, mode).await;
}
async fn spill(
    client: Arc<Client>,
    dialer: Arc<Dialer>,
    responses: &mut Responses,
    mode: XhttpMode,
) {
    let mut first = client.open(dialer.clone()).await.unwrap();
    let mut first_send = responses.recv().await.unwrap();
    first_send
        .send_data(Bytes::from(vec![42; 256 * 1024]), false)
        .unwrap();
    let second = client.open(dialer.clone()).await.unwrap();
    let _second_send = responses.recv().await.unwrap();
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
    assert!(client.open(dialer.clone()).await.is_err());
    if mode != XhttpMode::StreamOne {
        first.write_all(&[7; 128 * 1024]).await.unwrap();
        first.shutdown().await.unwrap();
    }
    drop(first);
    recover(client, dialer, responses).await;
    drop(second);
}
async fn recover(client: Arc<Client>, dialer: Arc<Dialer>, responses: &mut Responses) {
    let mut replacement = loop {
        match client.open(dialer.clone()).await {
            Ok(stream) => break stream,
            Err(_) => tokio::task::yield_now().await,
        }
    };
    let mut send = responses.recv().await.unwrap();
    send.send_data(Bytes::from_static(b"ok"), false).unwrap();
    let mut reply = [0; 2];
    replacement.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
}
