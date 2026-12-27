use super::*;
use carrier::Carrier;
struct Peer {
    carrier: Arc<Carrier>,
    memory: Memory,
    tasks: Tasks,
}
fn upload(method: &str, path: &str, data: &'static [u8]) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(format!("https://localhost/t/{path}"))
        .header("x-token", "secret")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(if data.is_empty() {
            Body::Empty
        } else {
            Body::Chunks([Bytes::from_static(data)].into())
        })
        .unwrap()
}
pub(super) async fn teardown() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for version in [XhttpVersion::H2, XhttpVersion::H3] {
            teardown_case(version).await;
        }
    })
    .await
    .unwrap();
}
async fn teardown_case(version: XhttpVersion) {
    let state = protected();
    let (original_carrier, _original_server, _original_endpoint) =
        streaming_carrier(state.clone(), version).await;
    let (shared_carrier, _shared_server, _shared_endpoint) =
        streaming_carrier_with_h3_limit(state.clone(), version, 2).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let tasks = Tasks::new();
    let retired = retire(&original_carrier, &memory, &tasks).await;
    let peer = Peer {
        carrier: shared_carrier,
        memory,
        tasks,
    };
    let request = upload("GET", "healthy", b"");
    let download = peer.send(request, StatusCode::OK).await;
    peer.park(&state).await;
    drop(retired);
    peer.recover(download).await;
}
async fn retire(
    original_carrier: &Arc<Carrier>,
    memory: &Memory,
    tasks: &Tasks,
) -> Response<Reader> {
    let retired = original_carrier
        .request(
            upload("GET", "retired", b""),
            memory.clone(),
            tasks,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(retired.status(), StatusCode::OK);
    retired
}
impl Peer {
    async fn send(&self, request: Request<Body>, status: StatusCode) -> Reader {
        let response = self
            .carrier
            .request(
                request,
                self.memory.clone(),
                &self.tasks,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.into_body()
    }
    async fn park(&self, state: &State) {
        let session = state.session("retired").unwrap();
        let parked = self.send(
            upload("POST", "retired/100", b""),
            StatusCode::SERVICE_UNAVAILABLE,
        );
        tokio::pin!(parked);
        tokio::select! {
            _ = &mut parked => panic!("far packet should wait for admission"),
            _ = async {
                while session.packet_requests.snapshot().active == 0 {
                    tokio::task::yield_now().await;
                }
            } => {},
        }
        state.close("retired");
        parked.await.read_to_end(&mut Vec::new()).await.unwrap();
    }
    async fn recover(&self, mut download: Reader) {
        let mut late = self
            .send(upload("POST", "retired/0", b"late"), StatusCode::CONFLICT)
            .await;
        late.read_to_end(&mut Vec::new()).await.unwrap();
        let mut alive = self
            .send(upload("POST", "healthy/0", b"alive"), StatusCode::OK)
            .await;
        alive.read_to_end(&mut Vec::new()).await.unwrap();
        let mut echoed = [0; 5];
        download.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"alive");
        assert!(!self.carrier.closed());
    }
}
pub(super) async fn errors() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
            for (method, path, status) in [
                ("GET", "/wrong".to_owned(), StatusCode::NOT_FOUND),
                ("GET", "/t/session".to_owned(), StatusCode::BAD_REQUEST),
                (
                    "PUT",
                    format!("/t/session/0?x_padding={}", "X".repeat(100)),
                    StatusCode::METHOD_NOT_ALLOWED,
                ),
            ] {
                plain(version, method, &path, status).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn plain(version: XhttpVersion, method: &str, path: &str, status: StatusCode) {
    let state = post_service();
    let (carrier, _server, _endpoint) = streaming_carrier(state, version).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let tasks = Tasks::new();
    let request = Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .header("origin", "https://probe.test")
        .body(Body::Empty)
        .unwrap();
    let response = carrier
        .request(request, memory.clone(), &tasks, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(response.status(), status, "{version:?} {method} {path}");
    check_plain(response, version).await;
    preflight(&carrier, memory, &tasks).await;
}
fn post_service() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .uplink
        .uplink_http_method = Some("POST".into());
    state
}
async fn check_plain(response: Response<Reader>, version: XhttpVersion) {
    for header in XHTTP_SUCCESS_HEADERS {
        assert!(
            !response.headers().contains_key(header),
            "{version:?}: {header}"
        );
    }
    let mut body = Vec::new();
    response.into_body().read_to_end(&mut body).await.unwrap();
    assert!(body.is_empty());
}
async fn preflight(carrier: &Arc<Carrier>, memory: Memory, tasks: &Tasks) {
    let response = carrier
        .request(
            Request::builder()
                .method("OPTIONS")
                .uri("https://localhost/t/")
                .header("origin", "https://probe.test")
                .header("access-control-request-method", "POST")
                .body(Body::Empty)
                .unwrap(),
            memory,
            tasks,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    check_preflight(response);
}
fn check_preflight(response: Response<Reader>) {
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers();
    assert!(headers.contains_key("x-padding"));
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["access-control-allow-origin"], "https://probe.test");
    assert_eq!(headers["access-control-allow-methods"], "POST");
    assert_eq!(headers["access-control-allow-headers"], "*");
}
pub(super) async fn known_path() {
    tokio::time::timeout(Duration::from_secs(30), async {
        for version in [XhttpVersion::H1, XhttpVersion::H2, XhttpVersion::H3] {
            for status in [
                StatusCode::BAD_REQUEST,
                StatusCode::NOT_FOUND,
                StatusCode::METHOD_NOT_ALLOWED,
                StatusCode::REQUEST_TIMEOUT,
                StatusCode::CONFLICT,
                StatusCode::PAYLOAD_TOO_LARGE,
                StatusCode::SERVICE_UNAVAILABLE,
            ] {
                known_status(version, status).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn known_status(version: XhttpVersion, status: StatusCode) {
    let state = status_service();
    let admission = if status == StatusCode::SERVICE_UNAVAILABLE {
        Some(state.admission.acquire(2).unwrap())
    } else {
        None
    };
    if status == StatusCode::CONFLICT {
        state.session("session").unwrap();
        state.close("session");
    }
    let _reader = if status == StatusCode::REQUEST_TIMEOUT {
        Some(attached_reader(&state, "session"))
    } else {
        None
    };
    expect_status(&state, version, status).await;
    drop(admission);
    wait_for_release(&state).await;
}
fn status_service() -> Arc<State> {
    let mut state = service();
    let config = &mut Arc::get_mut(&mut state).unwrap().config;
    config.host = Some("localhost".into());
    config.uplink.uplink_http_method = Some("POST".into());
    config.limits.packet_timeout_secs = 1;
    state
}
async fn expect_status(state: &Arc<State>, version: XhttpVersion, status: StatusCode) {
    let (carrier, _server, _endpoint) = streaming_carrier(state.clone(), version).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let tasks = Tasks::new();
    let request = invalid(status);
    let response = carrier
        .request(request, memory, &tasks, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(response.status(), status, "{version:?}");
    response
        .into_body()
        .read_to_end(&mut Vec::new())
        .await
        .unwrap();
    if version != XhttpVersion::H1 {
        assert!(!carrier.closed());
    }
}
fn invalid(status: StatusCode) -> Request<Body> {
    let request = Request::post("https://localhost/t/session/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)));
    let request = match status {
        StatusCode::BAD_REQUEST => request.header("x-data-0", "!"),
        StatusCode::NOT_FOUND => request.uri("https://wrong.test/t/session/0"),
        StatusCode::METHOD_NOT_ALLOWED => request.method("PUT"),
        StatusCode::REQUEST_TIMEOUT => request
            .uri("https://localhost/t/session/100")
            .header("content-length", "0"),
        StatusCode::PAYLOAD_TOO_LARGE => request.header("content-length", "17"),
        _ => request,
    };
    let body = if status == StatusCode::PAYLOAD_TOO_LARGE {
        Body::Chunks([Bytes::from_static(b"01234567890123456")].into())
    } else {
        Body::Empty
    };
    request.body(body).unwrap()
}
async fn wait_for_release(state: &State) {
    while state.requests.snapshot().active != 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}
