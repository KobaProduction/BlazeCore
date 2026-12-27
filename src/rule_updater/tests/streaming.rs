use super::*;
pub(super) async fn limit() {
    let resources = new_scope(GlobalLimits::default());
    timeout(Duration::from_secs(30), async {
        for chunked in [false, true] {
            check_limit(&resources, chunked).await;
        }
    })
    .await
    .unwrap();
}
async fn check_limit(resources: &Arc<ResourceScope>, chunked: bool) {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rules.json", listener.local_addr().unwrap());
    let fixture = tokio::spawn(serve_oversized(listener, chunked));
    let error = update(&source(&url, &path), Limits::default(), resources)
        .await
        .unwrap_err();
    fixture.await.unwrap();
    assert_eq!(error.to_string(), "download exceeds byte limit");
    assert_preserved(&path, &original);
}
async fn serve_oversized(listener: TcpListener, chunked: bool) {
    let (mut stream, _) = listener.accept().await.unwrap();
    request(&mut stream).await;
    let header = if chunked {
        "Transfer-Encoding: chunked\r\n"
    } else {
        ""
    };
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n").as_bytes())
        .await
        .unwrap();
    write_blocks(&mut stream, chunked).await;
}
async fn write_blocks(stream: &mut TcpStream, chunked: bool) {
    let block = [b' '; 16 * 1024];
    for _ in 0..(MAX_BYTES / block.len() as u64 + 1) {
        if chunked {
            stream.write_all(b"4000\r\n").await.unwrap();
        }
        stream.write_all(&block).await.unwrap();
        if chunked {
            stream.write_all(b"\r\n").await.unwrap();
        }
    }
    if chunked {
        let _ = stream.write_all(b"0\r\n\r\n").await;
    }
}
pub(super) async fn chunked() {
    let resources = new_scope(GlobalLimits::default());
    for length in [
        "",
        "Content-Length: 0\r\n",
        "Content-Length: 1\r\n",
        "Content-Length: 67108865\r\n",
    ] {
        check_chunked(length, &resources).await;
    }
}
async fn check_chunked(length: &str, resources: &Arc<ResourceScope>) {
    let dir = directory();
    let path = dir.path().join("rules.json");
    let mut bytes = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{length}\r\n{:x}\r\n",
        VALID.len()
    )
    .into_bytes();
    bytes.extend_from_slice(VALID);
    bytes.extend_from_slice(b"\r\n0\r\n\r\n");
    let (url, fixture) = serve(bytes).await;
    assert_eq!(
        update(&source(&url, &path), Limits::default(), resources)
            .await
            .unwrap(),
        Outcome::Updated
    );
    fixture.await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), VALID);
}
