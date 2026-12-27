use super::*;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio_util::sync::CancellationToken as Token;
type Seen = (usize, String, Vec<u8>);
type Paths = std::collections::BTreeSet<String>;
pub(super) async fn goaway() {
    for sessions in [1, 4] {
        tokio::time::timeout(Duration::from_secs(5), reacquire(sessions))
            .await
            .expect("retired packet lanes must reuse one exact-route replacement");
    }
}
async fn reacquire(sessions: usize) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, mut received) = tokio::sync::mpsc::channel(8);
    let retire = tokio_util::sync::CancellationToken::new();
    let retired = retire.clone();
    tasks.spawn(accept(listener, seen, retired));
    let client = replacement_client();
    let dialer = dial(address, 1);
    let mut streams = open(&client, &dialer, sessions).await;
    let mut paths = first_paths(&mut received, sessions).await;
    retire.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for stream in &mut streams {
        stream.write_all(b"b").await.unwrap();
    }
    check_paths(&mut received, sessions, &mut paths).await;
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
}
async fn open(
    client: &Arc<Client>,
    dialer: &Arc<Dialer>,
    sessions: usize,
) -> Vec<crate::xhttp::stream::Stream> {
    let mut streams = Vec::new();
    for _ in 0..sessions {
        let mut stream = client.open(dialer.clone()).await.unwrap();
        stream.write_all(b"a").await.unwrap();
        streams.push(stream);
    }
    streams
}
async fn first_paths(received: &mut Receiver<Seen>, sessions: usize) -> Paths {
    let mut paths = std::collections::BTreeSet::new();
    for _ in 0..sessions {
        let (index, path, bytes) = received.recv().await.unwrap();
        assert_eq!(index, 0);
        assert_eq!(bytes, b"a");
        paths.insert(path.strip_suffix("/0").unwrap().to_owned());
    }
    paths
}
async fn check_paths(received: &mut Receiver<Seen>, sessions: usize, paths: &mut Paths) {
    for _ in 0..sessions {
        let (index, path, bytes) = received.recv().await.unwrap();
        assert_eq!(index, 1);
        assert_eq!(bytes, b"b");
        assert!(paths.remove(path.strip_suffix("/1").unwrap()));
    }
    assert!(paths.is_empty());
}
fn replacement_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
        "pool":{"max_connections":2},"protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn accept(listener: Listener, seen: Sender<Seen>, retired: Token) {
    let mut connections = tokio::task::JoinSet::new();
    let mut index = 0;
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let index = {
            let current = index;
            index += 1;
            current
        };
        let seen = seen.clone();
        let retired = retired.clone();
        connections.spawn(serve(socket, seen, retired, index));
    }
}
type Connection = h2::server::Connection<tokio::net::TcpStream, Bytes>;
type Exchange = (Request<h2::RecvStream>, Respond);
async fn serve(socket: tokio::net::TcpStream, seen: Sender<Seen>, retired: Token, index: usize) {
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut downloads = Vec::new();
    let mut uploads = tokio::task::JoinSet::new();
    let mut draining = false;
    while let Some((request, mut respond)) =
        next(&mut connection, &retired, index, &mut draining).await
    {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        uploads.spawn(upload(request, respond, seen.clone(), index));
    }
}
async fn next(
    connection: &mut Connection,
    retired: &Token,
    index: usize,
    draining: &mut bool,
) -> Option<Exchange> {
    loop {
        let request = tokio::select! {
            _ = retired.cancelled(), if index == 0 && !*draining => {
                connection.graceful_shutdown();
                *draining = true;
                continue;
            },
            _request = connection.accept() => _request,
        };
        return request?.ok();
    }
}
async fn upload(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    seen: Sender<Seen>,
    index: usize,
) {
    let path = request.uri().path().to_owned();
    let mut body = request.into_body();
    let mut bytes = Vec::new();
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        bytes.extend_from_slice(&data);
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    respond.send_response(Response::new(()), true).unwrap();
    seen.send((index, path, bytes)).await.unwrap();
}
pub(super) async fn headers() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    tasks.spawn(stall(listener));
    let client = client(XhttpVersion::H2);
    let dialer = dial(address, 1);
    for _ in 0..2 {
        let mut stream = client.open(dialer.clone()).await.unwrap();
        stream.shutdown().await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
}
async fn stall(listener: Listener) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        connections.spawn(async move {
            let mut connection = h2::server::handshake(socket).await.unwrap();
            let mut pending = Vec::new();
            while let Some(Ok(request)) = connection.accept().await {
                pending.push(request);
            }
        });
    }
}
pub(super) async fn padding() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (listener, address) = listen().await;
        let tasks = Tasks::new();
        tasks.spawn(padded(listener));
        let client = client(XhttpVersion::H1);
        let mut stream = client.open(dial(address, 1)).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"ok");
    })
    .await
    .unwrap();
}
async fn padded(listener: Listener) {
    let (socket, _) = listener.accept().await.unwrap();
    let service = hyper::service::service_fn(|_: Request<hyper::body::Incoming>| async {
        Ok::<_, io::Error>(
            Response::builder()
                .header("x-padding", "X".repeat(20000))
                .body(Body::Chunks([Bytes::from_static(b"ok")].into()))
                .unwrap(),
        )
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .half_close(true)
        .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
        .await;
}
pub(super) async fn bursts() {
    tokio::time::timeout(Duration::from_secs(5), burst())
        .await
        .unwrap();
}
async fn burst() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(3);
    let release = tokio_util::sync::CancellationToken::new();
    let released = release.clone();
    tasks.spawn(burst_peer(listener, seen, released));
    let config = serde_json::from_value(serde_json::json!({
        "sc_max_each_post_bytes":16384, "sc_min_posts_interval_ms":1,
        "limits":{"max_requests_per_connection":4},
        "pool":{"max_connections":1}, "protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp);
    let dialer = dial(address, 1);
    exercise(client, dialer, received, release).await;
}
async fn exercise(
    client: Arc<Client>,
    dialer: Arc<Dialer>,
    mut received: Receiver<()>,
    release: Token,
) {
    let mut first = client.open(dialer.clone()).await.unwrap();
    first.write_all(&[42; 3 * 16384]).await.unwrap();
    for _ in 0..3 {
        received.recv().await.unwrap();
    }
    assert!(client.open(dialer.clone()).await.is_err());
    release.cancel();
    let second = loop {
        if let Ok(stream) = client.open(dialer.clone()).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 1);
    drop((first, second));
}
async fn burst_peer(listener: Listener, seen: Sender<()>, released: Token) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(4)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    let mut downloads = Vec::new();
    let mut uploads = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        uploads.spawn(hold(request, respond, seen.clone(), released.clone()));
    }
}
async fn hold(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    seen: Sender<()>,
    released: Token,
) {
    let mut body = request.into_body();
    while let Some(chunk) = body.data().await {
        body.flow_control()
            .release_capacity(chunk.unwrap().len())
            .unwrap();
    }
    seen.send(()).await.unwrap();
    released.cancelled().await;
    respond.send_response(Response::new(()), true).unwrap();
}
