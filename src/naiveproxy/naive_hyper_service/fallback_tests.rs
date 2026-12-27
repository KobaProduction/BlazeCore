use super::*;
use hyper::body::Body;

async fn hold_blocking_worker() -> std::sync::mpsc::Sender<()> {
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    tokio::task::spawn_blocking(move || {
        started.send(()).unwrap();
        let _ = wait.recv();
    });
    running.await.unwrap();
    release
}

async fn assert_stream_released(resources: &ResourceScope) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while resources.snapshot().streams.active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn fallback_cancellation_keeps_permit_until_file_io_completes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("page.txt"), b"page").unwrap();
        let root = Some(dir.path().to_path_buf());
        let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
            max_streams: Some(1),
            ..Default::default()
        });

        cancel_open(&root, &resources).await;
        cancel_read(&root, &resources).await;
    });
}
async fn cancel_open(root: &Option<PathBuf>, resources: &Arc<ResourceScope>) {
    let release = hold_blocking_worker().await;
    let mut opening = Box::pin(serve_fallback("/page.txt", root, false, resources));
    assert!(futures::poll!(&mut opening).is_pending());
    drop(opening);
    assert!(resources.try_stream().is_none());
    drop(release);
    assert_stream_released(resources).await;
}
async fn cancel_read(root: &Option<PathBuf>, resources: &Arc<ResourceScope>) {
    let mut response = serve_fallback("/page.txt", root, false, resources)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(resources.try_stream().is_none());
    let release = hold_blocking_worker().await;
    assert!(futures::poll!(response.body_mut().frame()).is_pending());
    drop(response);
    assert!(resources.try_stream().is_none());
    drop(release);
    assert_stream_released(resources).await;
}

#[tokio::test]
async fn large_get_is_chunked_and_head_has_no_body() {
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("large.bin")).unwrap();
    file.set_len(64 * 1024 * 1024).unwrap();
    let root = Some(dir.path().to_path_buf());
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    assert_head(&root, &resources).await;
    assert_chunked(&root, &resources).await;
}
async fn assert_head(root: &Option<PathBuf>, resources: &Arc<ResourceScope>) {
    let head = serve_fallback("/large.bin", root, true, resources)
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], "67108864");
    assert!(
        head.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}
async fn assert_chunked(root: &Option<PathBuf>, resources: &Arc<ResourceScope>) {
    let mut get = serve_fallback("/large.bin", root, false, resources)
        .await
        .unwrap();
    let chunk = get
        .body_mut()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(chunk.len(), 16 * 1024);
    assert_eq!(
        get.body().size_hint().exact(),
        Some(64 * 1024 * 1024 - 16 * 1024)
    );
}

#[tokio::test]
async fn fallback_serves_regular_index_and_rejects_nonregular_index() {
    let dir = tempfile::tempdir().unwrap();
    let root = Some(dir.path().to_path_buf());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let index = dir.path().join("index.html");
    std::fs::write(&index, b"index").unwrap();

    let response = serve_fallback("/", &root, false, &resources).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-length"], "5");
    assert_eq!(response.headers()["content-type"], "text/html");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"index")
    );

    std::fs::remove_file(&index).unwrap();
    std::fs::create_dir(&index).unwrap();
    let response = serve_fallback("/", &root, true, &resources).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[cfg(unix)]
#[tokio::test]
async fn fallback_serves_internal_symlink_from_the_open_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("article.txt"), b"article").unwrap();
    std::os::unix::fs::symlink(dir.path().join("article.txt"), dir.path().join("page.txt"))
        .unwrap();
    let root = Some(dir.path().to_path_buf());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let response = serve_fallback("/page.txt", &root, false, &resources)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-length"], "7");
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        Bytes::from_static(b"article")
    );
}

#[tokio::test]
async fn h2_fallback_head_and_get_preserve_body_contract_with_small_window() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let dir = tempfile::tempdir().unwrap();
        let content = b"file data across several H2 windows";
        std::fs::write(dir.path().join("file.txt"), content).unwrap();
        let config = config(&dir);
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(4);
        let mut peer = h2_test_peer::Peer::new(config, &builder).await;
        for method in [Method::HEAD, Method::GET] {
            assert_file(&mut peer, method, content).await;
        }
    })
    .await
    .expect("Naive H2 fallback stalled under stream flow control");
}

fn config(dir: &tempfile::TempDir) -> Arc<NaiveServiceConfig> {
    Arc::new(NaiveServiceConfig {
        peer: None,
        users: fixture_users(),
        fallback_path: Some(dir.path().to_path_buf()),
        resolver: Arc::new(crate::resolver::NativeResolver::new()),
        proxy_selector: Arc::new(ClientProxySelector::new(Vec::new())),
        udp_enabled: false,
        padding_enabled: false,
        slots: Arc::new(crate::resources::Budget::new(None)),
        resources: crate::resources::test_support::new_scope(Default::default()),
    })
}
async fn assert_file(peer: &mut h2_test_peer::Peer, method: Method, content: &[u8]) {
    let request = Request::builder()
        .method(method.clone())
        .uri("https://localhost/file.txt")
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap();
    let (response, _) = peer.request(request, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-length"],
        content.len().to_string()
    );
    let mut body = response.into_body();
    if method == Method::HEAD {
        assert!(body.data().await.is_none());
        return;
    }
    check_chunks(body, content).await;
}
async fn check_chunks(mut body: h2::RecvStream, content: &[u8]) {
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= 4);
        body.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(bytes, content);
}
#[cfg(unix)]
#[tokio::test]
async fn fallback_rejects_symlink_escape() {
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    let root = dir.path().join("public");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(dir.path().join("secret"), b"private").unwrap();
    std::os::unix::fs::symlink(dir.path().join("secret"), root.join("escape")).unwrap();
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    let response = serve_fallback("/escape", &Some(root), false, &resources)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
