use super::*;
pub(super) async fn update(
    source: &RuleSource,
    limits: Limits,
    resources: &Arc<ResourceScope>,
) -> io::Result<Outcome> {
    let dns = DnsRegistry::new(resources);
    let transfer = Transfer {
        dns: &dns,
        global: GlobalLimits::default(),
        limits,
    };
    let downloaded = fetch(source, &transfer).await?;
    let memory = MemorySources::from([(source.path.clone(), downloaded.loaded.clone())]);
    validate_memory(configs(source), memory, resources).await?;
    Install::save(
        &source.path,
        downloaded.bytes,
        downloaded.loaded.digest,
        None,
    )
    .await
}
pub(super) async fn fetch(source: &RuleSource, transfer: &Transfer<'_>) -> io::Result<Downloaded> {
    transfer
        .download_source(
            &inline_source(source),
            None,
            &mut http::DownloadState::default(),
            0,
        )
        .await
}
pub(super) fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

pub(super) async fn request(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut result = Vec::new();
    while !result.ends_with(b"\r\n\r\n") {
        result.push(stream.read_u8().await.unwrap());
        assert!(result.len() < 16 * 1024);
    }
    String::from_utf8(result).unwrap()
}

pub(super) async fn socks_connect(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> [u8; 10] {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut connect = [0; 10];
    stream.read_exact(&mut connect).await.unwrap();
    connect
}

pub(super) async fn serve(bytes: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/rules?token=QUERY_SECRET",
        listener.local_addr().unwrap()
    );
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request = request(&mut stream).await;
        assert!(request.starts_with("GET /rules?token=QUERY_SECRET HTTP/1.1\r\n"));
        assert!(request.contains("accept-encoding: identity"));
        let _ = stream.write_all(&bytes).await;
    });
    (url, task)
}

pub(super) fn stage_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(STAGE_SUFFIX);
    name.into()
}

pub(super) fn assert_preserved(path: &Path, original: &Metadata) {
    assert_eq!(std::fs::read(path).unwrap(), OLD);
    assert_eq!(stamp(&std::fs::metadata(path).unwrap()), stamp(original));
    assert!(!stage_path(path).exists());
}
