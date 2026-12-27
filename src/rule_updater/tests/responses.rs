use super::*;
pub(super) async fn atomic() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut held_reader = File::open(&path).unwrap();
    for expected in [Outcome::Updated, Outcome::Unchanged] {
        check_inode(&path, expected, &resources).await;
    }
    let mut old = Vec::new();
    held_reader.read_to_end(&mut old).unwrap();
    assert_eq!(old, OLD);
}
async fn check_inode(path: &Path, expected: Outcome, resources: &Arc<ResourceScope>) {
    let before = std::fs::metadata(path).unwrap();
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let report = update(&source(&url, path), Limits::default(), resources)
        .await
        .unwrap();
    fixture.await.unwrap();
    assert_eq!(report, expected);
    let after = std::fs::metadata(path).unwrap();
    assert_eq!(before.ino() == after.ino(), expected == Outcome::Unchanged);
    if expected == Outcome::Unchanged {
        assert_eq!(stamp(&before), stamp(&after));
    }
    assert_eq!(after.mode() & 0o777, 0o640);
    assert_eq!(std::fs::read(path).unwrap(), VALID);
    assert!(!stage_path(path).exists());
}
pub(super) async fn errors() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    for (bytes, expected) in failure_cases() {
        let (url, fixture) = serve(bytes).await;
        let error = update(&source(&url, &path), Limits::default(), &resources)
            .await
            .expect_err(expected);
        fixture.await.unwrap();
        let error = error.to_string();
        assert!(error.contains(expected), "expected {expected}: {error}");
        assert!(!error.contains("SECRET"), "{error}");
        assert!(!error.contains(&url), "{error}");
        assert_preserved(&path, &original);
    }
}
type Failure = (Vec<u8>, &'static str);
fn failure_cases() -> Vec<Failure> {
    let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    for _ in 0..1024 {
        compressed.write_all(&[b' '; 1024]).unwrap();
    }
    let bomb = compressed.finish().unwrap();
    let mut cases = status_failures();
    cases.extend(invalid_payloads());
    cases.extend([
        (
            response(200, "Content-Encoding: gzip\r\n", &bomb),
            "encoding unsupported",
        ),
        (response(200, "", &bomb), "validation"),
    ]);
    cases.extend(bad_lengths());
    cases.push(trailer());
    cases.extend(oversized_headers());
    cases
}
fn status_failures() -> Vec<Failure> {
    vec![
        (response(404, "", VALID), "status 404"),
        (response(500, "", VALID), "status 500"),
        (
            response(302, "Location: http://127.0.0.1/SECRET\r\n", VALID),
            "status 302",
        ),
        (response(206, "", VALID), "status 206"),
    ]
}
fn invalid_payloads() -> Vec<Failure> {
    vec![
        (response(200, "", b"not JSON QUERY_SECRET"), "validation"),
        (
            response(200, "", br#"{"version":1,"rules":["#),
            "validation",
        ),
        (
            response(200, "", br#"{"version":6,"rules":[]}"#),
            "validation",
        ),
        (
            response(200, "", br#"{"version":1,"rules":[{"unknown":true}]}"#),
            "validation",
        ),
        (
            response(200, "", br#"{"version":1,"rules":[]}"#),
            "validation",
        ),
    ]
}
fn bad_lengths() -> Vec<Failure> {
    vec![
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n".to_vec(),
            "size",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}".to_vec(),
            "truncated",
        ),
        (b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec(), "validation"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_vec(),
            "validation",
        ),
    ]
}
fn trailer() -> Failure {
    (
            [
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer\r\n\r\n{:x}\r\n",
                    VALID.len()
                )
                .as_bytes(),
                VALID,
                b"\r\n0\r\nX-Trailer: SECRET\r\n\r\n",
            ]
            .concat(),
            "trailers",
        )
}
fn oversized_headers() -> Vec<Failure> {
    vec![
        (
            response(
                200,
                &format!("X-Fill: {}\r\n", "a".repeat(MAX_HEADERS + 1)),
                VALID,
            ),
            "headers",
        ),
        (response(200, &"X-Fill: a\r\n".repeat(65), VALID), "headers"),
    ]
}

pub(super) async fn empty() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let (url, fixture) = serve(response(200, "", br#"{"version":1,"rules":[]}"#)).await;
    let error = update(&source(&url, &path), Limits::default(), &resources)
        .await
        .unwrap_err();
    fixture.await.unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "download failed BlazeCore rule validation"
    );
    assert_preserved(&path, &original);
}

fn set_future_timestamp(path: &Path) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(86400))
        .unwrap();
}
pub(super) async fn offline() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    set_future_timestamp(&path);
    let original = std::fs::metadata(&path).unwrap();
    assert_offline(&path, &resources).await;
    assert_preserved(&path, &original);
    let (url, fixture) = serve(response(200, "", OLD)).await;
    let report = update(&source(&url, &path), Limits::default(), &resources)
        .await
        .unwrap();
    fixture.await.unwrap();
    assert_eq!(report, Outcome::Unchanged);
    assert_preserved(&path, &original);
}
async fn assert_offline(path: &Path, resources: &Arc<ResourceScope>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let offline = format!("http://{}/?QUERY_SECRET", listener.local_addr().unwrap());
    drop(listener);
    assert!(
        update(&source(&offline, path), Limits::default(), resources)
            .await
            .is_err()
    );
}
