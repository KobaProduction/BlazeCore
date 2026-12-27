use super::*;
use carrier::Carrier;
struct Peer {
    carrier: Arc<Carrier>,
    memory: Memory,
    tasks: Tasks,
}
impl Peer {
    fn new(carrier: Arc<Carrier>) -> Self {
        let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
        let tasks = Tasks::new();
        Self {
            carrier,
            memory,
            tasks,
        }
    }
    async fn send(&self, request: Request<Body>, secs: u64) -> io::Result<Response<Reader>> {
        self.carrier
            .request(
                request,
                self.memory.clone(),
                &self.tasks,
                Duration::from_secs(secs),
            )
            .await
    }
}
fn options() -> http::request::Builder {
    Request::builder()
        .method("OPTIONS")
        .uri("https://localhost/t/")
}
pub(super) async fn aggregate() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
            overflow(version).await;
        }
    })
    .await
    .unwrap();
}
async fn overflow(version: XhttpVersion) {
    let state = service();
    let held = hold(&state);
    let (carrier, _server, _endpoint) = streaming_carrier(state.clone(), version).await;
    let peer = Peer::new(carrier);
    let result = peer.send(options().body(Body::Empty).unwrap(), 1).await;
    check_overflow(version, result);
    drop(held);
    assert!(state.sessions.lock().is_empty());
    assert_eq!(state.requests.snapshot().active, 0);
    assert_eq!(state.admission.snapshot().peak, 0);
    assert_eq!(state.memory.snapshot().peak, 0);
    if version != XhttpVersion::H1 {
        assert!(!peer.carrier.closed());
        let request = options().body(Body::Empty).unwrap();
        let response = peer.send(request, 1).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
fn check_overflow(version: XhttpVersion, result: io::Result<Response<Reader>>) {
    match result {
        Ok(response) => {
            assert_eq!(version, XhttpVersion::H1);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        Err(error) => {
            assert_ne!(version, XhttpVersion::H1);
            assert_ne!(error.kind(), io::ErrorKind::TimedOut);
        }
    }
}
pub(super) async fn required() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for connection_limit in [false, true] {
            for matching in [false, true] {
                let state = limited(connection_limit);
                check_required(state, matching).await;
            }
        }
    })
    .await
    .unwrap();
}
fn limited(connection_limit: bool) -> Arc<State> {
    let mut state = protected();
    let service = Arc::get_mut(&mut state).unwrap();
    if connection_limit {
        service.config.limits.max_requests_per_connection = 1;
    } else {
        service.requests = Arc::new(Budget::new(Some(1)));
    }
    state
}
async fn check_required(state: Arc<State>, matching: bool) {
    let (carrier, _server, _endpoint) =
        streaming_carrier_with_h3_limit(state.clone(), XhttpVersion::H3, 2).await;
    let peer = Peer::new(carrier);
    let mut download = peer.send(download_request(), 2).await.unwrap().into_body();
    assert!(peer.send(probe(matching), 2).await.is_err());
    assert!(!peer.carrier.closed());
    assert_eq!(state.requests.snapshot().active, 1);
    assert_eq!(state.admission.snapshot().active, 1);
    let _writer = echo(&state, &mut download).await;
    // Explicit teardown avoids waiting for the idle H3 cancellation probe.
    state.close("session");
    assert!(download.read_to_end(&mut Vec::new()).await.is_err());
    while state.requests.snapshot().active != 0 {
        tokio::task::yield_now().await;
    }
    let response = peer.send(probe(true), 2).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
fn download_request() -> Request<Body> {
    Request::get("https://localhost/t/session")
        .header("x-token", "secret")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(Body::Empty)
        .unwrap()
}
fn probe(matching: bool) -> Request<Body> {
    let mut probe = options();
    if matching {
        probe = probe.header("x-token", "secret");
    }
    probe.body(Body::Empty).unwrap()
}
async fn echo(state: &Arc<State>, download: &mut Reader) -> Writer {
    let session = state.session("session").unwrap();
    let mut writer = session.state.lock().writer.take().unwrap();
    writer.write_all(b"alive").await.unwrap();
    let mut echoed = [0; 5];
    download.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"alive");
    writer
}
pub(super) async fn h1() {
    tokio::time::timeout(Duration::from_secs(2), async {
        for request_limit_reached in [false, true] {
            for (path, token_header) in [("/t/session/0", ""), ("/wrong", "X-Token: secret\r\n")] {
                check_h1(request_limit_reached, path, token_header).await;
            }
        }
    })
    .await
    .unwrap();
}
fn hold(state: &State) -> BudgetPermit {
    state
        .requests
        .acquire(state.config.limits.max_requests.unwrap())
        .unwrap()
}
async fn check_h1(request_limit_reached: bool, path: &str, token_header: &str) {
    let state = protected();
    let held = request_limit_reached.then(|| hold(&state));
    let (mut client, server) = tokio::io::duplex(8192);
    let serving = state.clone().serve_h1(
        Box::new(server),
        tokio::time::Instant::now() + Duration::from_secs(1),
    );
    let probe = h1_probe(&mut client, path, token_header, request_limit_reached);
    let (result, ()) = tokio::join!(serving, probe);
    result.unwrap();
    drop(held);
    assert!(state.sessions.lock().is_empty());
    assert_eq!(state.requests.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().peak, 0);
}
async fn h1_probe(
    client: &mut tokio::io::DuplexStream,
    path: &str,
    token_header: &str,
    request_limit_reached: bool,
) {
    let request = format!(
        "POST {path} HTTP/1.1\r\n\
                             Host: localhost\r\n\
                             {token_header}Content-Length: 16\r\n\
                             Expect: 100-continue\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    if request_limit_reached {
        assert!(response.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
    } else {
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    }
    check_hidden(response);
}
fn check_hidden(response: Vec<u8>) {
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();
    for forbidden in [
        "100 continue",
        "x-padding:",
        "access-control-",
        "cache-control:",
        "x-accel-buffering:",
    ] {
        assert!(!response.contains(forbidden), "{forbidden}");
    }
}
pub(super) async fn unmatched() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.host = Some("front.test".into());
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .server_max_header_bytes = 256;
    for uri in [
        "http://front.test/wrong",
        "http://wrong.test/t/session",
        "http://front.test/wrong/%FF",
        "http://front.test/%FF",
    ] {
        for oversized in [false, true] {
            check_unmatched(&state, uri, oversized).await;
        }
    }
    check_oversized(&state).await;
}
async fn check_unmatched(state: &Arc<State>, uri: &str, oversized: bool) {
    let request = Request::builder()
        .method("OPTIONS")
        .uri(uri)
        .header("origin", "https://probe.test")
        .header("x-extra", "X".repeat(if oversized { 512 } else { 1 }))
        .body(())
        .unwrap();
    let (_, body) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    let response = state.handle(request, body).await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "{uri}, {oversized}"
    );
    assert!(response.headers().is_empty());
}
async fn check_oversized(state: &Arc<State>) {
    let request = Request::builder()
        .method("OPTIONS")
        .uri("http://front.test/t/session")
        .header("origin", "https://probe.test")
        .header("x-extra", "X".repeat(512))
        .body(())
        .unwrap();
    let (_, body) = pipe(state.new_memory());
    let response = state.handle(request, body).await;
    assert_eq!(
        response.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
    assert!(response.headers().is_empty());
}
