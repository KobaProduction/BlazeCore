use super::*;
use carrier::Carrier;
pub(super) async fn mismatches() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
            for method in ["OPTIONS", "GET", "POST"] {
                for (path, tokens) in [
                    ("/t/session/0", vec![]),
                    ("/t/session/0", vec!["wrong"]),
                    ("/t/session/0", vec!["secret", "secret"]),
                    ("/wrong", vec!["secret"]),
                    ("/%FF/t/", vec!["secret"]),
                ] {
                    mismatch(version, method, path, tokens).await;
                }
            }
        }
    })
    .await
    .unwrap();
}
async fn mismatch(version: XhttpVersion, method: &str, path: &str, tokens: Vec<&str>) {
    let state = protected();
    // The unfinished rejected upload still occupies a QUIC stream
    // until the client observes STOP_SENDING on its idle probe.
    let (carrier, _server, _endpoint) =
        streaming_carrier_with_h3_limit(state.clone(), version, 2).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let tasks = Tasks::new();
    let (request, _writer) = mismatch_request(method, path, tokens, &memory);
    let response = carrier
        .request(request, memory.clone(), &tasks, Duration::from_secs(1))
        .await
        .unwrap();
    check_mismatch(response, version, method, path).await;
    check_empty(&state);
    // H1 closes a connection whose request body was left unread.
    if version == XhttpVersion::H1 && method == "POST" {
        return;
    }
    probe(&carrier, memory).await;
}
fn check_empty(state: &State) {
    assert!(state.sessions.lock().is_empty());
    assert_eq!(state.admission.snapshot().peak, 0);
    assert_eq!(state.memory.snapshot().peak, 0);
}
fn mismatch_request(
    method: &str,
    path: &str,
    tokens: Vec<&str>,
    memory: &Memory,
) -> (Request<Body>, Writer) {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .header("origin", "https://probe.test")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)));
    for token in tokens {
        request = request.header("x-token", token);
    }
    let (writer, body) = pipe(memory.clone());
    let body = if method == "POST" {
        request = request.header("content-length", "16");
        Body::stream(body)
    } else {
        Body::Empty
    };
    (request.body(body).unwrap(), writer)
}
async fn check_mismatch(
    response: Response<Reader>,
    version: XhttpVersion,
    method: &str,
    path: &str,
) {
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "{version:?} {method} {path}"
    );
    for name in XHTTP_SUCCESS_HEADERS {
        assert!(!response.headers().contains_key(name), "{name}");
    }
    assert_eq!(
        response
            .into_body()
            .read_to_end(&mut Vec::new())
            .await
            .unwrap(),
        0
    );
}
async fn probe(carrier: &Arc<Carrier>, memory: Memory) {
    let next = Tasks::new();
    let valid = Request::builder()
        .method("OPTIONS")
        .uri("https://localhost/t/")
        .header("x-token", "secret")
        .body(Body::Empty)
        .unwrap();
    let response = carrier
        .request(valid, memory, &next, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
pub(super) async fn before_admission() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.matching_headers =
        [("x-token".into(), "secret".into())].into();
    let _admission = state.admission.acquire(2).unwrap();
    for values in [vec![], vec!["wrong"], vec!["secret", "secret"]] {
        check_rejection(&state, values).await;
    }
}
async fn check_rejection(state: &Arc<State>, values: Vec<&str>) {
    let mut request = Request::post("https://localhost/t/session/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", "16");
    for value in values {
        request = request.header("x-token", value);
    }
    let (_writer, mut body) = pipe(state.new_memory());
    let started = body.defer();
    let handling = state.handle(request.body(()).unwrap(), body);
    let response = tokio::time::timeout(Duration::from_secs(1), handling)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(response.headers().is_empty());
    assert!(started.await.is_err());
    assert!(state.sessions.lock().is_empty());
    assert_eq!(state.admission.snapshot().active, 2);
    assert_eq!(state.memory.snapshot().peak, 0);
}
enum Case {
    MissingHeader,
    WrongHeader,
    DuplicateHeader,
    MalformedSuffix,
    UnmatchedPath,
}
pub(super) async fn siblings() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for version in [XhttpVersion::H2, XhttpVersion::H3] {
            for case in [
                Case::MissingHeader,
                Case::WrongHeader,
                Case::DuplicateHeader,
                Case::MalformedSuffix,
                Case::UnmatchedPath,
            ] {
                sibling(version, case).await;
            }
        }
    })
    .await
    .unwrap();
}
fn make(method: &str, path: &str) -> http::request::Builder {
    Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .header("x-token", "secret")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
}
struct Peer {
    carrier: Arc<Carrier>,
    memory: Memory,
    tasks: Tasks,
}
async fn sibling(version: XhttpVersion, case: Case) {
    let mut state = service();
    let service = Arc::get_mut(&mut state).unwrap();
    service.config.matching_headers = [("x-token".into(), "secret".into())].into();
    service.config.limits.max_requests_per_session = Some(2);
    let (carrier, _server, _endpoint) =
        streaming_carrier_with_h3_limit(state.clone(), version, 2).await;
    let peer = Peer::new(carrier);
    peer.hold().await;
    let mut download = peer.download().await;
    assert_eq!(state.requests.snapshot().active, 1);
    assert_eq!(state.admission.snapshot().active, 1);
    assert_eq!(state.memory.snapshot().active, 4);
    peer.reject(case).await;
    peer.resume().await;
    let mut echoed = [0; 8];
    download.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"liveheld");
    assert!(!peer.carrier.closed());
}
impl Peer {
    fn new(carrier: Arc<carrier::Carrier>) -> Self {
        let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
        let tasks = Tasks::new();
        Self {
            carrier,
            memory,
            tasks,
        }
    }
    async fn send(&self, request: Request<Body>, status: StatusCode) -> Response<Reader> {
        let response = self
            .carrier
            .request(
                request,
                self.memory.clone(),
                &self.tasks,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response
    }
    async fn hold(&self) {
        let packet = make("POST", "/t/session/1")
            .header("content-length", "4")
            .body(Body::Chunks([Bytes::from_static(b"held")].into()))
            .unwrap();
        let response = self.send(packet, StatusCode::OK).await;
        response
            .into_body()
            .read_to_end(&mut Vec::new())
            .await
            .unwrap();
    }
    async fn download(&self) -> Reader {
        let request = make("GET", "/t/session").body(Body::Empty).unwrap();
        self.send(request, StatusCode::OK).await.into_body()
    }
    fn invalid(case: Case) -> http::request::Builder {
        match case {
            Case::MissingHeader => Request::get("https://localhost/t/session/0"),
            Case::WrongHeader => {
                Request::get("https://localhost/t/session/0").header("x-token", "wrong")
            }
            Case::DuplicateHeader => make("GET", "/t/session/0").header("x-token", "secret"),
            Case::MalformedSuffix => make("GET", "/t/%FF"),
            Case::UnmatchedPath => make("GET", "/wrong"),
        }
    }
    async fn reject(&self, case: Case) {
        let invalid = Self::invalid(case);
        let response = self
            .send(invalid.body(Body::Empty).unwrap(), StatusCode::NOT_FOUND)
            .await;
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin")
        );
        response
            .into_body()
            .read_to_end(&mut Vec::new())
            .await
            .unwrap();
    }
    async fn resume(&self) {
        let request = make("POST", "/t/session/0")
            .body(Body::Chunks([Bytes::from_static(b"live")].into()))
            .unwrap();
        let response = self.send(request, StatusCode::OK).await;
        response
            .into_body()
            .read_to_end(&mut Vec::new())
            .await
            .unwrap();
    }
}
