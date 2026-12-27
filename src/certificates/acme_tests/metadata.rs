use super::*;
pub(super) fn clock() {
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let providers = providers(&clock);
    let raw = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let assert_providers = |expected| assert_time(&providers, expected, raw);
    let positive = crate::clock::test_offset(&clock, 600_000_000);
    assert_providers(raw + 600);
    let negative = crate::clock::test_offset(&clock, -600_000_000);
    drop(positive);
    assert_providers(raw - 600);
    drop(negative);
    assert_providers(raw);
}
fn providers(clock: &Arc<crate::clock::RuntimeClock>) -> [Arc<dyn TimeProvider>; 3] {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca = tempfile::NamedTempFile::new().unwrap();
    ca.write_all(certificate.cert.pem().as_bytes()).unwrap();
    [
        client_tls_at(None, clock.time_provider())
            .unwrap()
            .time_provider
            .clone(),
        client_tls_at(Some(ca.path()), clock.time_provider())
            .unwrap()
            .time_provider
            .clone(),
        challenge::tls_config("localhost", &[0; 32], clock.time_provider())
            .unwrap()
            .time_provider
            .clone(),
    ]
}
fn assert_time(providers: &[Arc<dyn TimeProvider>], expected: u64, raw: u64) {
    for provider in providers {
        let actual = provider.current_time().unwrap().as_secs();
        assert!(
            actual.abs_diff(expected) <= 1,
            "provider time {actual}, expected {expected} (raw {raw})"
        );
    }
    assert!(now().abs_diff(raw.try_into().unwrap()) <= 1);
}
pub(super) fn retries() {
    let mut headers = http::HeaderMap::new();
    assert!(parse_retry_after(&headers).unwrap().is_none());
    for value in [
        http::HeaderValue::from_static("invalid"),
        http::HeaderValue::from_static("-1"),
        http::HeaderValue::from_static("Sat, 01 Jan 2000 00:00:00 GMT"),
        http::HeaderValue::from_bytes(b"\xff").unwrap(),
    ] {
        headers.insert(http::header::RETRY_AFTER, value);
        assert!(parse_retry_after(&headers).unwrap().is_none());
    }
    valid_headers(&mut headers);
    overflow(&mut headers)
}
fn valid_headers(headers: &mut http::HeaderMap) {
    for (value, seconds) in [("0", 0), (" 120\t", 120)] {
        headers.insert(http::header::RETRY_AFTER, value.parse().unwrap());
        let before = Instant::now();
        let deadline = parse_retry_after(headers).unwrap().unwrap();
        let after = Instant::now();
        let delay = Duration::from_secs(seconds);
        assert!((before + delay..=after + delay).contains(&deadline));
    }
    let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(3600));
    headers.insert(http::header::RETRY_AFTER, date.parse().unwrap());
    let remaining = parse_retry_after(headers)
        .unwrap()
        .unwrap()
        .duration_since(Instant::now());
    assert!((3598..=3600).contains(&remaining.as_secs()));
}
fn overflow(headers: &mut http::HeaderMap) {
    for seconds in [MAX_RETRY_AFTER.as_secs() + 1, u64::MAX] {
        headers.insert(
            http::header::RETRY_AFTER,
            seconds.to_string().parse().unwrap(),
        );
        let error = parse_retry_after(headers).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "ACME Retry-After exceeds supported range"
        );
    }
}
pub(super) fn nonce() {
    for directory in [
        json!({}),
        json!({"newNonce": null}),
        json!({"newNonce": 123}),
        json!({"newNonce": ""}),
        json!({"newNonce": "/nonce"}),
        json!({"newNonce": "https://ca.test/non ce"}),
        json!({"newNonce": format!("https://ca.test/{}", "n".repeat(65536))}),
    ] {
        reject_directory(directory);
    }
    validate_directory(
        http::StatusCode::OK,
        br#"{"newNonce":"https://ca.test/nonce"}"#,
        None,
    )
    .unwrap();
}
fn reject_directory(directory: Value) {
    let error = validate_directory(
        http::StatusCode::OK,
        &serde_json::to_vec(&directory).unwrap(),
        None,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "invalid ACME directory");
}
