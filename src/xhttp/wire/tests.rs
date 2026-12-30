use super::*;

#[test]
fn custom_uplink_methods_route_without_an_inbound_method_override() {
    let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(
        serde_json::json!({"path": "/t", "protocol": {"type": "socks"}}),
    )
    .unwrap();
    let path = Path::new(&config.path, true).unwrap();
    for (method, suffix, expected) in [
        ("PATCH", "session", Kind::Upload("session".into())),
        ("OPTIONS", "session/8", Kind::Packet("session".into(), 8)),
        ("PUT", "", Kind::One),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("/t/{suffix}?x_padding={}", "X".repeat(100)))
            .body(())
            .unwrap();
        assert_eq!(classify(&config, &path, &request), Ok(expected));
    }
}

fn request(
    config: &ResolvedXhttpClientConfig,
    path: &Path,
    authority: &str,
    secure: bool,
    transfer: Transfer<'_>,
) -> io::Result<Request<()>> {
    let target = RequestTarget {
        path,
        authority,
        headers: &config.headers,
        metadata: config.metadata(),
        padding: &config.padding,
        padding_bytes: &config.x_padding_bytes,
    };
    super::request(config, target, secure, transfer, None)
}
fn download(session: &str) -> Transfer<'_> {
    Transfer {
        session,
        sequence: None,
        upload: false,
    }
}
fn upload(session: &str, sequence: Option<u64>) -> Transfer<'_> {
    Transfer {
        session,
        sequence,
        upload: true,
    }
}

#[test]
fn classification_uses_decoded_paths() {
    let config: ResolvedXhttpServerConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "path": "/t", "host": "front.test", "protocol": {"type": "socks"}
        }))
        .unwrap();
    let path = Path::new(&config.path, true).unwrap();
    for (uri, status) in [
        ("http://front.test/t/session", StatusCode::BAD_REQUEST),
        ("http://wrong.test/t/session", StatusCode::NOT_FOUND),
    ] {
        let request = Request::get(uri).body(()).unwrap();
        assert_eq!(classify(&config, &path, &request), Err(status));
    }
    check_decoded(config, path);
}
fn check_decoded(config: ResolvedXhttpServerConfig, path: Path) {
    for (uri, matched) in [
        ("/wrong", false),
        ("/t", false),
        ("/tother/", false),
        ("/t/%FF", false),
        ("/t/", true),
        ("/t/session", true),
        ("/%74/session", true),
        ("/t/?next=/wrong", true),
    ] {
        let request = Request::builder()
            .method("OPTIONS")
            .uri(format!("http://front.test{uri}"))
            .body(())
            .unwrap();
        assert_eq!(classify(&config, &path, &request).is_ok(), matched);
    }
}

#[test]
fn matching_headers_require_one_exact_value_per_name() {
    let mut config: ResolvedXhttpServerConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "protocol": {"type": "socks"}
        }))
        .unwrap();
    assert!(has_matching_headers(&config, &HeaderMap::new()));
    config
        .matching_headers
        .insert("X-Token".into(), "Secret".into());
    config.matching_headers.insert("X-Empty".into(), "".into());
    config.validate().unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("x-token", "Secret".parse().unwrap());
    assert!(!has_matching_headers(&config, &headers));
    headers.insert("x-empty", "".parse().unwrap());
    headers.insert("x-extra", "allowed".parse().unwrap());
    assert!(has_matching_headers(&config, &headers));
    check_invalid_headers(config, headers);
}
fn check_invalid_headers(config: ResolvedXhttpServerConfig, mut headers: HeaderMap) {
    for values in [
        vec![],
        vec![""],
        vec!["secret"],
        vec!["Secret "],
        vec!["Secret, Secret"],
        vec!["Secret", "Secret"],
        vec!["Secret", "wrong"],
        vec!["wrong", "Secret"],
    ] {
        headers.remove("x-token");
        for value in values {
            headers.append("x-token", value.parse().unwrap());
        }
        assert!(!has_matching_headers(&config, &headers));
    }
}

#[test]
fn matching_headers_accept_one_of_the_configured_values() {
    let config: ResolvedXhttpServerConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "matching_headers": {"X-Token": ["old", "new"]}, "protocol": {"type": "socks"}
        }))
        .unwrap();
    config.validate().unwrap();
    check_accepted_headers(config);
}
fn check_accepted_headers(config: ResolvedXhttpServerConfig) {
    for (values, matched) in [
        (vec!["old"], true),
        (vec!["new"], true),
        (vec![], false),
        (vec!["other"], false),
        (vec!["old, new"], false),
        (vec!["old", "new"], false),
        (vec!["new", "new"], false),
    ] {
        let mut headers = HeaderMap::new();
        for value in &values {
            headers.append("x-token", value.parse().unwrap());
        }
        assert_eq!(
            has_matching_headers(&config, &headers),
            matched,
            "{values:?}"
        );
    }
}

#[test]
fn padding_acceptance_range_does_not_override_request_header_limit() {
    let mut server: ResolvedXhttpServerConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "host": "front.test", "path": "/upload", "x_padding_bytes": "100-20000",
            "protocol": {"type": "socks"}
        }))
        .unwrap();
    server.validate().unwrap();
    let path = Path::new(&server.path, true).unwrap();
    for padding in [100, 20000] {
        check_padding(&mut server, &path, padding);
    }
}
fn check_padding(server: &mut ResolvedXhttpServerConfig, path: &Path, padding: u32) {
    let client: ResolvedXhttpClientConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "x_padding_bytes": padding, "protocol": {"type": "socks"}
        }))
        .unwrap();
    let request = request(&client, path, "front.test", true, download("id")).unwrap();
    check_limit(server, path, &request, padding);
}
fn check_limit(
    server: &mut ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
    padding: u32,
) {
    server.server_max_header_bytes = 0;
    assert_eq!(
        classify(server, path, request),
        if padding == 100 {
            Ok(Kind::Download("id".into()))
        } else {
            Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        }
    );
    server.server_max_header_bytes = 32768;
    assert_eq!(
        classify(server, path, request),
        Ok(Kind::Download("id".into()))
    );
}

#[test]
fn default_wire_classification_and_rejections() {
    let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(
        serde_json::json!({"path":"/a%2Fb?q=x", "host":"front.test", "protocol":{"type":"socks"}}),
    )
    .unwrap();
    let path = Path::new(&config.path, true).unwrap();
    check_default_methods(&config, &path);
    check_rejected(&config, &path);
    check_referer(config, path);
}
fn make(method: &str, suffix: &str, padding: usize) -> Request<()> {
    Request::builder()
        .method(method)
        .uri(format!("http://FRONT.test:8443/a%252Fb/{suffix}"))
        .header(
            "referer",
            format!("https://front.test/?x_padding={}", "X".repeat(padding)),
        )
        .body(())
        .unwrap()
}
fn check_default_methods(config: &ResolvedXhttpServerConfig, path: &Path) {
    for (method, suffix, expected) in [
        ("GET", "id", Kind::Download("id".into())),
        ("POST", "id", Kind::Upload("id".into())),
        ("POST", "", Kind::One),
        ("POST", "id/0/ignored", Kind::Packet("id".into(), 0)),
        ("GET", "id/1", Kind::Packet("id".into(), 1)),
    ] {
        assert_eq!(
            classify(config, path, &make(method, suffix, 100)),
            Ok(expected)
        );
    }
}
fn check_rejected(config: &ResolvedXhttpServerConfig, path: &Path) {
    for size in [0, 99, 1001] {
        assert_eq!(
            classify(config, path, &make("GET", "id", size)),
            Err(StatusCode::BAD_REQUEST)
        );
    }
    for seq in ["-1", "18446744073709551616", "abc"] {
        assert_eq!(
            classify(config, path, &make("POST", &format!("id/{seq}"), 100)),
            Err(StatusCode::BAD_REQUEST)
        );
    }
}
fn check_referer(config: ResolvedXhttpServerConfig, path: Path) {
    let mut request = make("GET", "id", 100);
    *request.uri_mut() = "/a%252Fb/id?x_padding=short".parse().unwrap();
    request
        .headers_mut()
        .insert("host", "front.test:443".parse().unwrap());
    assert!(classify(&config, &path, &request).is_ok());
    request.headers_mut().remove("referer");
    assert_eq!(
        classify(&config, &path, &request),
        Err(StatusCode::BAD_REQUEST)
    );
    *request.method_mut() = Method::OPTIONS;
    assert_eq!(classify(&config, &path, &request), Ok(Kind::Options));
    request
        .headers_mut()
        .insert("host", "wrong.test".parse().unwrap());
    assert_eq!(
        classify(&config, &path, &request),
        Err(StatusCode::NOT_FOUND)
    );
}
#[test]
fn path_query_and_escaping_preserved() {
    assert_eq!(
        Path::new("a%2Fb?q=a%2Bb", true)
            .unwrap()
            .request("session", Some("12"), "q=a%2Bb"),
        "/a%252Fb/session/12?q=a%2Bb"
    );
}

#[test]
fn sequence_metadata_round_trips_in_every_placement_pair() {
    let placements = ["path", "query", "header", "cookie"];
    for session_placement in placements {
        for sequence_placement in placements {
            round_trip(session_placement, sequence_placement);
        }
    }
}
fn round_trip(session_placement: &str, sequence_placement: &str) {
    use crate::config::test_support::from_json;
    use serde_json::json;
    let config = json!({
        "path": "/upload.json?existing=a%2Bb",
        "sessionIDPlacement": session_placement,
        "seqPlacement": sequence_placement,
        "protocol": {"type": "socks"}
    });
    let client: ResolvedXhttpClientConfig = from_json(config.clone()).unwrap();
    let server: ResolvedXhttpServerConfig = from_json(config).unwrap();
    client.validate().unwrap();
    server.validate().unwrap();
    let path = Path::new(&client.path, client.metadata().uses_path()).unwrap();
    let uses_path = session_placement == "path" || sequence_placement == "path";
    check_pairs(&client, &server, &path, uses_path);
    let request = request(&client, &path, "localhost", true, upload("", None)).unwrap();
    assert_eq!(classify(&server, &path, &request), Ok(Kind::One));
}
fn check_pairs(
    client: &ResolvedXhttpClientConfig,
    server: &ResolvedXhttpServerConfig,
    path: &Path,
    uses_path: bool,
) {
    for (sequence, upload, expected) in [
        (None, false, Kind::Download("abc".into())),
        (None, true, Kind::Upload("abc".into())),
        (Some(0), true, Kind::Packet("abc".into(), 0)),
        (Some(u64::MAX), true, Kind::Packet("abc".into(), u64::MAX)),
    ] {
        let transfer = Transfer {
            session: "abc",
            sequence,
            upload,
        };
        let request = request(client, path, "localhost", true, transfer).unwrap();
        assert_eq!(classify(server, path, &request), Ok(expected));
        assert!(request.uri().query().unwrap().contains("existing=a%2Bb"));
        if uses_path {
            assert!(request.uri().path().starts_with("/upload.json/"));
        } else {
            assert_eq!(request.uri().path(), "/upload.json");
        }
    }
}

#[test]
fn sequence_metadata_uses_configured_keys_and_rejects_invalid_sequence() {
    use crate::config::test_support::from_json;
    use serde_json::json;

    let config = json!({
        "path": "/upload?keep=yes",
        "session_id_placement": "cookie",
        "session_id_key": "test_session",
        "seq_placement": "header",
        "seq_key": "X-Test-Sequence",
        "protocol": {"type": "socks"}
    });
    let client: ResolvedXhttpClientConfig = from_json(config.clone()).unwrap();
    let server: ResolvedXhttpServerConfig = from_json(config).unwrap();
    let path = Path::new(&client.path, client.metadata().uses_path()).unwrap();
    check_keys(client, server, path);
}
fn check_keys(client: ResolvedXhttpClientConfig, server: ResolvedXhttpServerConfig, path: Path) {
    let request = request(&client, &path, "localhost", false, upload("abc", Some(42))).unwrap();
    assert_eq!(request.headers()["cookie"], "test_session=abc");
    assert_eq!(request.headers()["x-test-sequence"], "42");
    assert_eq!(request.uri().path_and_query().unwrap(), "/upload?keep=yes");
    check_invalid_sequence(server, path, request);
}
fn check_invalid_sequence(server: ResolvedXhttpServerConfig, path: Path, mut request: Request<()>) {
    for invalid in ["+42", "-1", "18446744073709551616", "1,2"] {
        request
            .headers_mut()
            .insert("x-test-sequence", invalid.parse().unwrap());
        assert_eq!(
            classify(&server, &path, &request),
            Err(StatusCode::BAD_REQUEST)
        );
    }
    request
        .headers_mut()
        .insert("x-test-sequence", "42".parse().unwrap());
    request.headers_mut().remove("cookie");
    assert_eq!(
        classify(&server, &path, &request),
        Err(StatusCode::BAD_REQUEST)
    );
}
#[test]
fn referer_padding_replaces_query_and_accepts_relative_references() {
    let client: ResolvedXhttpClientConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "path": "/t?q=a%2Bb&x_padding=short",
            "x_padding_bytes": 100,
            "protocol": {"type": "socks"}
        }))
        .unwrap();
    let server: ResolvedXhttpServerConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "path": client.path,
            "protocol": {"type": "socks"}
        }))
        .unwrap();
    let path = Path::new(&client.path, true).unwrap();
    check_relative(client, server, path);
}
fn check_relative(
    client: ResolvedXhttpClientConfig,
    server: ResolvedXhttpServerConfig,
    path: Path,
) {
    let mut request = request(&client, &path, "front.test", true, download("id")).unwrap();
    assert_eq!(request.uri().query(), Some("q=a%2Bb&x_padding=short"));
    assert_eq!(
        request.headers()["referer"],
        format!("https://front.test/t/?x_padding={}", "X".repeat(100))
    );
    for referer in [
        format!("/t/?x_padding={}", "X".repeat(100)),
        format!("?x_padding={}", "X".repeat(100)),
    ] {
        request
            .headers_mut()
            .insert("referer", referer.parse().unwrap());
        assert_eq!(
            classify(&server, &path, &request),
            Ok(Kind::Download("id".into()))
        );
    }
}

#[test]
fn streaming_content_type_overrides_custom_header_unless_disabled() {
    let config: ResolvedXhttpClientConfig =
        crate::config::test_support::from_json(serde_json::json!({
            "headers":{"Content-Type":"application/octet-stream"},
            "protocol":{"type":"socks"}
        }))
        .unwrap();
    let path = Path::new("", true).unwrap();
    check_content_type(config, path);
}
fn check_content_type(mut config: ResolvedXhttpClientConfig, path: Path) {
    for disabled in [false, true] {
        config.no_grpc_header = disabled;
        let request = request(&config, &path, "localhost", true, upload("session", None)).unwrap();
        assert_eq!(request.headers().get_all("content-type").iter().count(), 1);
        assert_eq!(
            request.headers()["content-type"],
            if disabled {
                "application/octet-stream"
            } else {
                "application/grpc"
            }
        );
    }
}
#[test]
fn packet_up_reads_split_cookie_fields_with_session_after_payload() {
    use crate::config::xhttp::{UplinkPlacement, XhttpUplink};

    // Xray appends the session after the payload. H2 may split the fields.
    let mut headers = HeaderMap::new();
    for field in ["x_data_0=YW", "x_data_1=JjZA", "x_session=abcd"] {
        headers.append("cookie", field.parse().unwrap());
    }
    let settings = XhttpUplink {
        uplink_data_placement: UplinkPlacement::Cookie,
        ..Default::default()
    };
    assert_eq!(metadata::cookie(&headers, "x_session"), Some("abcd"));
    assert_eq!(uplink::read(&settings, &headers).unwrap(), b"abcd");
}

#[test]
fn default_payload_concatenates_header_and_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert("x-data-0", "YWJj".parse().unwrap());
    headers.insert("cookie", "X-Data_0=ZGVm".parse().unwrap());
    let settings = crate::config::xhttp::XhttpUplink::default();
    assert_eq!(uplink::read(&settings, &headers).unwrap(), b"abcdef");
    headers.insert("x-data-0", "**".parse().unwrap());
    assert!(uplink::read(&settings, &headers).is_err());
}
