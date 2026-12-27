use super::*;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken as Token;
type Incoming = Request<h2::RecvStream>;
async fn collect(request: Incoming) -> Vec<u8> {
    let mut body = request.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    bytes
}
fn number(request: &Incoming) -> usize {
    request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}
pub(super) async fn sent() {
    tokio::time::timeout(Duration::from_secs(5), budget())
        .await
        .expect("download before the POST acknowledgement must not deadlock");
}
async fn budget() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    tasks.spawn(sent_peer(listener));
    let client = budget_client();
    let stream = client.open(dial(address, 1)).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let ((), bytes) = tokio::join!(
        async {
            write.write_all(&[42; 16384]).await.unwrap();
            write.shutdown().await.unwrap();
        },
        async {
            let mut bytes = Vec::new();
            read.read_to_end(&mut bytes).await.unwrap();
            bytes
        }
    );
    assert_eq!(bytes, vec![7; 512 * 1024]);
}
fn budget_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":16384,
        "limits":{"max_buffered_bytes":16384,"max_session_buffered_bytes":16384},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn sent_peer(listener: Listener) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let (download, mut downloads) = tokio::sync::mpsc::channel(1);
    let mut uploads = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            download
                .send(respond.send_response(Response::new(()), false).unwrap())
                .await
                .unwrap();
            continue;
        }
        let send = downloads.recv().await.unwrap();
        uploads.spawn(hold(request, respond, send));
    }
}
async fn hold(request: Incoming, mut respond: Respond, send: h2::SendStream<Bytes>) {
    let mut body = request.into_body();
    let mut size = 0;
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        size += data.len();
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    assert_eq!(size, 16384);
    crate::xhttp::carrier::send_h2(
        Body::Chunks([Bytes::from(vec![7; 512 * 1024])].into()),
        send,
    )
    .await
    .unwrap();
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn limits() {
    for (request_limit, byte_limit, depth, hold_head_only, aggregate_only) in [
        (9, 4 * 1024 * 1024, 30, false, false),
        (128, 8 * 1024, 30, false, false),
        (128, 4 * 1024 * 1024, 8, true, false),
        (8, 4 * 1024 * 1024, 30, false, true),
        (128, 8 * 1024, 30, false, true),
    ] {
        let client = pipeline(request_limit, byte_limit, depth, aggregate_only);
        tokio::time::timeout(Duration::from_secs(5), limit_case(client, hold_head_only))
            .await
            .expect("packet sending must pipeline until its explicit request or byte bound");
    }
}
fn pipeline(
    request_limit: usize,
    byte_limit: usize,
    depth: usize,
    aggregate_only: bool,
) -> Arc<Client> {
    let limits = if aggregate_only {
        serde_json::json!({"max_requests":request_limit, "max_buffered_bytes":byte_limit})
    } else {
        serde_json::json!({"max_requests_per_session":request_limit, "max_session_buffered_bytes":byte_limit})
    };
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":1024, "sc_min_posts_interval_ms":1,
            "packet_pipeline_depth":depth,
        "limits":limits,
        "pool":{"max_connections":1}, "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn limit_case(client: Arc<Client>, hold_head_only: bool) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(16);
    let release = tokio_util::sync::CancellationToken::new();
    let released = release.clone();
    tasks.spawn(limit_peer(listener, seen, released, hold_head_only));
    let mut stream = client.open(dial(address, 1)).await.unwrap();
    for sequence in 0..9 {
        stream.write_all(&[sequence; 1024]).await.unwrap();
    }
    check_bounds(received, release).await;
    stream.shutdown().await.unwrap();
}
async fn check_bounds(mut received: tokio::sync::mpsc::Receiver<usize>, release: Token) {
    for sequence in 0..8 {
        assert_eq!(received.recv().await.unwrap(), sequence);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err()
    );
    release.cancel();
    assert_eq!(received.recv().await.unwrap(), 8);
}
async fn limit_peer(
    listener: Listener,
    seen: Sender<usize>,
    released: Token,
    hold_head_only: bool,
) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut uploads = tokio::task::JoinSet::new();
    let mut downloads = Vec::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        let seen = seen.clone();
        let released = released.clone();
        uploads.spawn(report(request, respond, seen, released, hold_head_only));
    }
}
async fn report(
    request: Incoming,
    mut respond: Respond,
    seen: Sender<usize>,
    released: Token,
    hold_head_only: bool,
) {
    assert_eq!(request.headers()[http::header::CONTENT_LENGTH], "1024");
    let sequence = number(&request);
    let bytes = collect(request).await;
    assert_eq!(bytes, vec![sequence as u8; 1024]);
    seen.send(sequence).await.unwrap();
    if !hold_head_only || sequence == 0 {
        released.cancelled().await;
    }
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn rotation() {
    tokio::time::timeout(Duration::from_secs(5), rotation_case())
        .await
        .unwrap();
}
type Seen = Sender<(i32, Option<usize>)>;
async fn rotation_case() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(6);
    let first_ack = tokio_util::sync::CancellationToken::new();
    let rest_acks = tokio_util::sync::CancellationToken::new();
    let release = [first_ack.clone(), rest_acks.clone()];
    tasks.spawn(rotate(listener, seen, release));
    let client = xmux();
    let dialer = dial(address, 1);
    drive(client, dialer, received, first_ack, rest_acks).await;
}
fn xmux() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":1, "sc_min_posts_interval_ms":1,
        "xmux":{"maxConnections":1,"hMaxRequestTimes":3},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn drive(
    client: Arc<Client>,
    dialer: Arc<Dialer>,
    mut received: tokio::sync::mpsc::Receiver<(i32, Option<usize>)>,
    first_ack: Token,
    rest_acks: Token,
) {
    let mut stream = client.open(dialer.clone()).await.unwrap();
    assert_eq!(received.recv().await.unwrap(), (0, None));
    for (sequence, expected) in [0, 1, 1, 1, 2].into_iter().enumerate() {
        stream.write_all(b"x").await.unwrap();
        assert_eq!(received.recv().await.unwrap(), (expected, Some(sequence)));
        if sequence == 1 {
            first_ack.cancel();
        }
    }
    rest_acks.cancel();
    stream.shutdown().await.unwrap();
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 3);
}
async fn rotate(listener: Listener, seen: Seen, release: [Token; 2]) {
    let mut connections = tokio::task::JoinSet::new();
    for index in 0..=i32::MAX {
        let (socket, _) = listener.accept().await.unwrap();
        let seen = seen.clone();
        let release = release.clone();
        connections.spawn(connection(socket, seen, release, index));
    }
}
async fn connection(socket: tokio::net::TcpStream, seen: Seen, release: [Token; 2], index: i32) {
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut uploads = tokio::task::JoinSet::new();
    let mut downloads = Vec::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            seen.send((index, None)).await.unwrap();
            continue;
        }
        let sequence = number(&request);
        let seen = seen.clone();
        let release = release[usize::from(sequence != 0)].clone();
        uploads.spawn(fragment(request, respond, seen, release, (index, sequence)));
    }
}
async fn fragment(
    request: Incoming,
    mut respond: Respond,
    seen: Seen,
    release: Token,
    (index, sequence): (i32, usize),
) {
    let mut body = request.into_body();
    assert_eq!(body.data().await.unwrap().unwrap(), b"x"[..]);
    assert!(body.data().await.is_none());
    seen.send((index, Some(sequence))).await.unwrap();
    release.cancelled().await;
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn aggregate() {
    tokio::time::timeout(Duration::from_secs(5), aggregate_case())
        .await
        .unwrap();
}
async fn aggregate_case() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(8);
    let release = tokio_util::sync::CancellationToken::new();
    let released = release.clone();
    tasks.spawn(aggregate_peer(listener, seen, released));
    let client = aggregate_client();
    let dialer = dial(address, 1);
    cancel(client, dialer, received, release).await;
}
fn aggregate_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes": 1024,
        "sc_min_posts_interval_ms": 1,
        "limits": {"max_requests": 2},
        "pool": {"max_connections": 1},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn cancel(
    client: Arc<Client>,
    dialer: Arc<Dialer>,
    mut received: tokio::sync::mpsc::Receiver<Vec<u8>>,
    release: Token,
) {
    let mut first = client.open(dialer.clone()).await.unwrap();
    let mut second = client.open(dialer).await.unwrap();
    first.write_all(&[1; 1024]).await.unwrap();
    assert_eq!(received.recv().await.unwrap(), [1; 1024]);
    second.write_all(&[2; 2048]).await.unwrap();
    assert_eq!(received.recv().await.unwrap(), [2; 1024]);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err()
    );
    drop(first);
    assert_eq!(received.recv().await.unwrap(), [2; 1024]);
    release.cancel();
    second.shutdown().await.unwrap();
}
async fn aggregate_peer(listener: Listener, seen: Sender<Vec<u8>>, released: Token) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut uploads = tokio::task::JoinSet::new();
    let mut downloads = Vec::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        let seen = seen.clone();
        let released = released.clone();
        uploads.spawn(async move {
            let bytes = collect(request).await;
            seen.send(bytes).await.unwrap();
            released.cancelled().await;
            let _ = respond.send_response(Response::new(()), true);
        });
    }
}
