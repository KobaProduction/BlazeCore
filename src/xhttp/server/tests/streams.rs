use super::*;
#[derive(Debug)]
struct CloseDownload {
    keep_upload: bool,
}
#[async_trait]
impl TcpServerHandler for CloseDownload {
    async fn setup_server_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let keep_upload = self.keep_upload;
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if keep_upload {
                stream.write_all(b"bye").await.unwrap();
            }
            stream.shutdown().await.unwrap();
            if keep_upload {
                let _ = stream.read_to_end(&mut Vec::new()).await;
            }
        })))
    }
}

pub(super) async fn eof() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().inner = Arc::new(CloseDownload { keep_upload: true });
    for id in ["a", "b", "c"] {
        assert_eq!(
            request(&state, "POST", &format!("{id}/0"), b"hello")
                .await
                .status(),
            StatusCode::OK
        );
        let response = request(&state, "GET", id, b"").await;
        let data = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(data, b"bye".as_slice());
        drop(data);
        tokio::task::yield_now().await;
        assert_eq!(state.admission.snapshot().active, 0);
        assert_eq!(state.memory.snapshot().active, 0);
    }
}

pub(super) async fn download() {
    let mut state = inactivity_service(16);
    Arc::get_mut(&mut state).unwrap().inner = Arc::new(CloseDownload { keep_upload: true });
    let status = request(&state, "POST", "a/0", b"0123456789abcdef")
        .await
        .status();
    assert_eq!(status, StatusCode::OK);
    let response = request(&state, "GET", "a", b"").await;
    let data = tokio::time::timeout(Duration::from_secs(1), response.into_body().collect())
        .await
        .expect("download must not wait for packet memory")
        .unwrap()
        .to_bytes();
    assert_eq!(data, b"bye".as_slice());
    drop(data);
    tokio::task::yield_now().await;
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}

#[derive(Debug)]
struct DrainUpload;

#[async_trait]
impl TcpServerHandler for DrainUpload {
    async fn setup_server_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, vec![42; 16384]);
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        })))
    }
}

pub(super) async fn forward() {
    let (state, upload) = upload().await;
    let download = request(&state, "GET", "a", b"").await;
    let data = tokio::time::timeout(Duration::from_secs(1), download.into_body().collect())
        .await
        .expect("stream upload must transfer its existing byte permits")
        .unwrap()
        .to_bytes();
    assert_eq!(data, b"ok".as_slice());
    drop(data);
    upload.into_body().collect().await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}
async fn upload() -> (Arc<State>, Response<Body>) {
    let mut state = inactivity_service(16384);
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.inner = Arc::new(DrainUpload);
    inner.memory = Arc::new(Budget::new(Some(16384)));
    inner.config.limits.max_buffered_bytes = Some(16384);
    inner.config.sc_stream_up_server_secs = crate::config::xhttp::XhttpRange::Number(-1);
    let (mut writer, body) = pipe(state.new_memory());
    writer.write_all(&[42; 16384]).await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(state.memory.snapshot().active, 16384);
    let upload = Request::post("http://localhost/t/a")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(())
        .unwrap();
    let upload = state.handle(upload, body).await;
    assert_eq!(upload.status(), StatusCode::OK);
    (state, upload)
}
use crate::config::xhttp::{XhttpMode, XhttpRange};
pub(super) async fn late() {
    for mode in [XhttpMode::Auto, XhttpMode::StreamUp] {
        for attach in [false, true] {
            late_upload(mode, attach).await;
        }
    }
}
async fn late_upload(mode: XhttpMode, attach: bool) {
    let mut state = service();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.inner = Arc::new(CloseDownload { keep_upload: true });
    inner.config.mode = mode;
    inner.config.sc_stream_up_server_secs = XhttpRange::Number(-1);
    let session = state.session("a").unwrap();
    let response = request(&state, "GET", "a", b"").await;
    let data = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(data, b"bye".as_slice());
    drop(data);
    assert!(!session.cancel.is_cancelled());
    assert_eq!(state.admission.snapshot().active, 1);
    reject_packet(&state, mode).await;
    finish(&state, &session, attach).await;
}
async fn reject_packet(state: &Arc<State>, mode: XhttpMode) {
    assert_eq!(
        request(state, "POST", "a/0", b"").await.status(),
        if mode == XhttpMode::Auto {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        }
    );
}
async fn finish(state: &Arc<State>, session: &Session, attach: bool) {
    tokio::time::advance(Duration::from_secs(29)).await;
    state.reap();
    assert!(!session.cancel.is_cancelled());
    if attach {
        let response = request(state, "POST", "a", b"tail").await;
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await.unwrap();
        tokio::task::yield_now().await;
    } else {
        tokio::time::advance(Duration::from_secs(1)).await;
        let claim = session.claim_stream_upload();
        assert!(matches!(claim, Err(StatusCode::CONFLICT)));
        state.reap();
    }
    assert!(session.cancel.is_cancelled());
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}
pub(super) async fn idle() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (carrier, _server, _endpoint) = streaming_carrier(service(), XhttpVersion::H3).await;
        let (mut writer, mut response, _tasks) = open(&carrier).await;
        writer.write_all(b"head").await.unwrap();
        let mut echoed = [0; 4];
        response.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"head");
        tokio::time::sleep(Duration::from_secs(11)).await;
        writer.write_all(b"tail").await.unwrap();
        response.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"tail");
        writer.shutdown().await.unwrap();
        assert_eq!(response.read(&mut echoed).await.unwrap(), 0);
        assert!(!carrier.closed());
    })
    .await
    .unwrap();
}

pub(super) async fn ended() {
    for version in [XhttpVersion::H2, XhttpVersion::H3] {
        for suffix in ["", "idle"] {
            end(version, suffix).await;
        }
    }
}
async fn open(carrier: &Arc<carrier::Carrier>) -> (Writer, Reader, Tasks) {
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let (writer, reader) = pipe(memory.clone());
    let tasks = Tasks::new();
    let request = Request::post("https://localhost/t/")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(Body::stream(reader))
        .unwrap();
    let response = carrier
        .request(request, memory, &tasks, Duration::from_secs(1))
        .await
        .unwrap()
        .into_body();
    (writer, response, tasks)
}
fn stream_request(suffix: &str, reader: Reader) -> Request<Body> {
    Request::post(format!("https://localhost/t/{suffix}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(Body::stream(reader))
        .unwrap()
}
async fn end(version: XhttpVersion, suffix: &str) {
    let state = idle_service();
    let (carrier, _server, _endpoint) = streaming_carrier(state.clone(), version).await;
    let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
    let (_writer, reader) = pipe(memory.clone());
    let upload = Tasks::new();
    let request = stream_request(suffix, reader);
    let response = carrier
        .request(request, memory.clone(), &upload, Duration::from_secs(1))
        .await
        .unwrap()
        .into_body();
    if !suffix.is_empty() {
        state.close(suffix);
    }
    verify_end(response, version, &upload).await;
    probe(&carrier, memory, version, suffix).await;
}
fn idle_service() -> Arc<State> {
    let mut state = service();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.inner = Arc::new(CloseDownload { keep_upload: false });
    inner.config.limits.max_requests_per_connection = 1;
    inner.config.sc_stream_up_server_secs = crate::config::xhttp::XhttpRange::Number(-1);
    state
}
async fn verify_end(mut response: Reader, version: XhttpVersion, upload: &Tasks) {
    let mut data = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(1), response.read_to_end(&mut data))
        .await
        .unwrap();
    assert!(data.is_empty());
    if version == XhttpVersion::H2 {
        result.unwrap();
        tokio::time::timeout(Duration::from_secs(1), upload.wait())
            .await
            .unwrap();
        assert!(!upload.cancel.is_cancelled());
    } else {
        // H3's idle sender observes STOP_SENDING on its ten-second probe.
        tokio::time::timeout(Duration::from_secs(12), upload.cancel.cancelled())
            .await
            .unwrap();
    }
}
async fn probe(
    carrier: &Arc<carrier::Carrier>,
    memory: Memory,
    version: XhttpVersion,
    suffix: &str,
) {
    let next = Tasks::new();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        carrier.request(
            Request::builder()
                .method("OPTIONS")
                .uri("https://localhost/t/")
                .body(Body::Empty)
                .unwrap(),
            memory,
            &next,
            Duration::from_secs(1),
        ),
    )
    .await
    .unwrap()
    .unwrap_or_else(|error| panic!("{version:?} {suffix}: {error}"));
    assert_eq!(response.status(), StatusCode::OK, "{version:?} {suffix}");
}
