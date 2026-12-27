use super::*;
use crate::xhttp::carrier::Carrier;
use crate::xhttp::stream::Reader;
pub(super) async fn isolation() {
    for version in [XhttpVersion::H1, XhttpVersion::H2] {
        isolation_case(version).await;
    }
}
async fn isolation_case(version: XhttpVersion) {
    let (address, _server) = echo_peer(version, false).await;
    let client = client(version);
    let first = dial(address, 1);
    let second = dial(address, 2);
    tokio::time::timeout(Duration::from_secs(5), exercise(&client, &first, &second))
        .await
        .unwrap();
    assert_eq!(
        first.opens.load(Ordering::Relaxed),
        if version == XhttpVersion::H1 { 3 } else { 1 }
    );
    assert_eq!(second.opens.load(Ordering::Relaxed), 1);
    let weak = Arc::downgrade(&client);
    drop(client);
    tokio::task::yield_now().await;
    assert!(weak.upgrade().is_none());
}
async fn exchange_raw(client: &Arc<Client>, dialer: Arc<Dialer>) {
    let mut stream = client.open(dialer).await.unwrap();
    stream.write_all(b"data: raw bytes\n\n").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut result = Vec::new();
    stream.read_to_end(&mut result).await.unwrap();
    assert_eq!(result, b"data: raw bytes\n\n");
}
async fn exercise(client: &Arc<Client>, first: &Arc<Dialer>, second: &Arc<Dialer>) {
    let mut survivor = client.open(first.clone()).await.unwrap();
    survivor.write_all(b"ok\0\xff").await.unwrap();
    survivor.read_exact(&mut [0; 4]).await.unwrap();
    for dialer in [first.clone(), first.clone(), second.clone()] {
        exchange_raw(client, dialer).await;
    }
    survivor.write_all(b"still alive").await.unwrap();
    let mut result = [0; 11];
    survivor.read_exact(&mut result).await.unwrap();
    assert_eq!(&result, b"still alive");
    survivor.shutdown().await.unwrap();
    assert_eq!(survivor.read(&mut [0; 1]).await.unwrap(), 0);
}
pub(super) async fn early() {
    for mode in [XhttpMode::StreamOne, XhttpMode::StreamUp] {
        tokio::time::timeout(Duration::from_secs(5), early_case(mode))
            .await
            .unwrap();
    }
}
fn early_client(mode: XhttpMode) -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "limits":{"max_buffered_bytes":65536,"max_session_buffered_bytes":65536},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, mode)
}
async fn early_case(mode: XhttpMode) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let expected: Vec<_> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
    tasks.spawn(serve_tail(listener, expected.clone(), mode));
    let client = early_client(mode);
    let dialer = dial(address, 1);
    let mut stream = client.open(dialer.clone()).await.unwrap();
    stream.write_all(&[7; 2048]).await.unwrap();
    stream.write.closed().await;
    let mut actual = Vec::new();
    stream.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
    stream._tasks.wait().await;
    assert!(stream.write_all(b"after response").await.is_err());
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
}
async fn serve_tail(listener: Listener, response_bytes: Vec<u8>, mode: XhttpMode) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::Builder::new()
        .initial_window_size(1024)
        .handshake(socket)
        .await
        .unwrap();
    let requests = Tasks::new();
    let uploaded = tokio_util::sync::CancellationToken::new();
    while let Some(Ok((request, respond))) = connection.accept().await {
        let uploaded = uploaded.clone();
        let response_bytes = response_bytes.clone();
        requests.spawn(tail(request, respond, response_bytes, mode, uploaded));
    }
}
async fn tail(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    response_bytes: Vec<u8>,
    mode: XhttpMode,
    uploaded: tokio_util::sync::CancellationToken,
) {
    let post = request.method() == http::Method::POST;
    let mut incoming = request.into_body();
    if post {
        assert_eq!(incoming.data().await.unwrap().unwrap(), &[7; 1024][..]);
        uploaded.cancel();
    } else {
        uploaded.cancelled().await;
    }
    let upload_only = post && mode == XhttpMode::StreamUp;
    let mut send = respond
        .send_response(Response::new(()), upload_only)
        .unwrap();
    if !upload_only {
        send.send_data(Bytes::from(response_bytes), true).unwrap();
    }
    // Dropping the unread POST queues NO_ERROR after its response.
}
pub(super) async fn eviction() {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let client = client(XhttpVersion::H2);
    let unavailable = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let bad_address = ([127, 0, 0, 1], unavailable.local_addr().unwrap().port()).into();
    drop(unavailable);
    assert!(client.open(dial(bad_address, 99)).await.is_err());
    tokio::time::timeout(Duration::from_secs(5), async {
        routes(&client, address).await;
    })
    .await
    .unwrap();
}
async fn routes(client: &Arc<Client>, address: SocketAddr) {
    for key in 0..6 {
        let dialer = dial(address, key);
        let mut stream = client.open(dialer.clone()).await.unwrap();
        stream.write_all(b"route").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"route");
        assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
        drop(stream);
        tokio::task::yield_now().await;
    }
}
pub(super) async fn idle() {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let client = client(XhttpVersion::H2);
    let dialer = dial(address, 1);
    let mut first = client.open(dialer.clone()).await.unwrap();
    first.write_all(b"a").await.unwrap();
    assert_eq!(first.read_u8().await.unwrap(), b'a');
    tokio::time::sleep(Duration::from_millis(1100)).await;
    first.shutdown().await.unwrap();
    assert_eq!(first.read(&mut [0; 1]).await.unwrap(), 0);
    drop(first);
    tokio::task::yield_now().await;
    let second = client.open(dialer.clone()).await.unwrap();
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
    drop(second);
}

pub(super) async fn draining() {
    let (address, _server) = echo_peer(XhttpVersion::H2, true).await;
    let config = serde_json::from_value(serde_json::json!({
        "pool":{"max_connections":1},"protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::StreamOne);
    let dialer = dial(address, 1);
    tokio::time::timeout(Duration::from_secs(5), tail_slots(client, dialer))
        .await
        .unwrap();
}
async fn drain_tail(mut first: crate::xhttp::stream::Stream) {
    first.write_all(b"tail").await.unwrap();
    first.shutdown().await.unwrap();
    let mut tail = Vec::new();
    first.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"tail");
}
async fn tail_slots(client: Arc<Client>, dialer: Arc<Dialer>) {
    let mut first = client.open(dialer.clone()).await.unwrap();
    first.write_all(b"a").await.unwrap();
    assert_eq!(first.read_u8().await.unwrap(), b'a');
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(client.open(dialer.clone()).await.is_err());
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
    drain_tail(first).await;
    tokio::task::yield_now().await;
    let second = client.open(dialer.clone()).await.unwrap();
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
    drop(second);
}
pub(super) async fn goaway() {
    tokio::time::timeout(Duration::from_secs(5), retire())
        .await
        .unwrap();
}
async fn retire() {
    let (address, _server) = echo_peer(XhttpVersion::H2, true).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024 * 1024))), Some(1024 * 1024));
    let tasks = Tasks::new();
    let carrier = tcp(address).await;
    let (mut writer, reader) = pipe(memory.clone());
    writer.write_all(b"first").await.unwrap();
    let mut response = post(&carrier, reader, memory, &tasks).await;
    assert_eq!(response.read_u8().await.unwrap(), b'f');
    while !carrier.closed() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    writer.write_all(b" tail").await.unwrap();
    writer.shutdown().await.unwrap();
    let mut tail = Vec::new();
    response.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"irst tail");
}
async fn tcp(address: SocketAddr) -> Arc<Carrier> {
    crate::xhttp::carrier::Carrier::tcp(
        Box::new(tokio::net::TcpStream::connect(address).await.unwrap()),
        XhttpVersion::H2,
        8192,
    )
    .await
    .unwrap()
}
async fn post(carrier: &Arc<Carrier>, reader: Reader, memory: Memory, tasks: &Tasks) -> Reader {
    carrier
        .request(
            Request::post("http://localhost/")
                .body(Body::stream(reader))
                .unwrap(),
            memory,
            tasks,
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .into_body()
}
pub(super) async fn errors() {
    for respond in [true, false] {
        let (listener, address) = listen().await;
        let tasks = Tasks::new();
        tasks.spawn(reject(listener, respond));
        let client = client(XhttpVersion::H1);
        let mut stream = client.open(dial(address, 1)).await.unwrap();
        stream.write_all(b"handshake").await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        if respond {
            assert!(error.to_string().contains("403"), "{error}");
        } else {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
    }
}
async fn reject(listener: Listener, respond: bool) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut header = [0; 8192];
    assert!(stream.read(&mut header).await.unwrap() > 0);
    if respond {
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    }
    std::future::pending::<()>().await;
}
pub(super) async fn budget() {
    for global_limit in [16384, 65536] {
        tokio::time::timeout(Duration::from_secs(3), download(global_limit))
            .await
            .expect("download must progress at an exact one-frame byte budget");
    }
}
async fn download(global_limit: usize) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    tasks.spawn(single_frame(listener));
    let config = serde_json::from_value(serde_json::json!({
        "limits":{"max_buffered_bytes":global_limit,
            "max_session_buffered_bytes": if global_limit == 16384 {65536} else {16384}},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::StreamOne);
    let mut stream = client.open(dial(address, 1)).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, vec![42; 16384]);
}
async fn single_frame(listener: Listener) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    while let Some(Ok((_, mut respond))) = connection.accept().await {
        let mut send = respond.send_response(Response::new(()), false).unwrap();
        send.send_data(Bytes::from(vec![42; 16384]), true).unwrap();
    }
}
