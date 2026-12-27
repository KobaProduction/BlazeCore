use super::*;
pub(super) async fn malformed() {
    for encoded in [
        "a", "YQ=", "YQ==", "+w", "/w", "YR", "YQ,Yg", "Y Q", "YQ?x=1", "YWJjZGU",
    ] {
        for header in [None, Some("X-Early-Data"), Some("Sec-WebSocket-Protocol")] {
            check_encoded(header, encoded).await;
        }
    }
    for (header, extra, expected_response) in DUPLICATE_EXAMPLES {
        check_duplicate_request(header, extra, expected_response).await;
    }
}
async fn check_duplicate_request(header: &str, extra: &str, expected_response: &str) {
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&request("/ws", extra)).await.unwrap();
    assert!(
        WebsocketTcpServerHandler::new(vec![target("/ws", 4, Some(header))])
            .setup_server_stream(Box::new(server))
            .await
            .is_err()
    );
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert_eq!(response, expected_response);
}
async fn check_encoded(header: Option<&str>, encoded: &str) {
    let (mut peer, server) = tokio::io::duplex(8192);
    let request = early_request(header, encoded);
    peer.write_all(&request).await.unwrap();
    let handler = WebsocketTcpServerHandler::new(vec![target("/ws", 4, header)]);
    assert!(
        handler.setup_server_stream(Box::new(server)).await.is_err(),
        "{encoded}"
    );
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert_eq!(
        response,
        if header.is_none() && encoded == "Y Q" {
            BAD_REQUEST_RESPONSE
        } else {
            ""
        }
    );
}
const DUPLICATE_EXAMPLES: [(&str, &str, &str); 4] = [
    (
        "X-Early-Data",
        "X-Early-Data: YQ\r\nx-early-data: Yg\r\n",
        "",
    ),
    (
        "Sec-WebSocket-Protocol",
        "Sec-WebSocket-Protocol: YQ\r\nsec-websocket-protocol: Yg\r\n",
        "",
    ),
    (
        "Sec-WebSocket-Protocol",
        "Sec-WebSocket-Protocol: YQ\r\nHost: other.test\r\n",
        BAD_REQUEST_RESPONSE,
    ),
    (
        "Sec-WebSocket-Protocol",
        "Sec-WebSocket-Protocol: YQ\r\nSec-WebSocket-Key: duplicate\r\n",
        BAD_REQUEST_RESPONSE,
    ),
];
pub(super) async fn invalid_upgrade() {
    let valid = String::from_utf8(request("/ws", "Sec-WebSocket-Protocol: YQ\r\n")).unwrap();
    for max in [0, 32] {
        for invalid in [
            valid.replace("HTTP/1.1", "HTTP/1.0"),
            valid.replace("Host: example.test\r\n", ""),
            valid.replace(
                "Host: example.test",
                "Host: example.test\r\nHost: other.test",
            ),
            valid.replace("Connection: Upgrade\r\n", ""),
            valid.replace("dGhlIHNhbXBsZSBub25jZQ==", "invalid"),
        ] {
            check_invalid(max, &invalid).await;
        }
    }
}
async fn check_invalid(max: usize, invalid: &str) {
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(invalid.as_bytes()).await.unwrap();
    let error = WebsocketTcpServerHandler::new(vec![target(
        "/ws",
        max,
        (max > 0).then_some("Sec-WebSocket-Protocol"),
    )])
    .setup_server_stream(Box::new(FlushGatedStream::new(server)))
    .await
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "400 Bad Request");
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert_eq!(response, BAD_REQUEST_RESPONSE);
}
pub(super) async fn duplicate() {
    for max in [0, 32] {
        check_duplicate(max).await;
    }
}
async fn check_duplicate(max: usize) {
    let (mut peer, server) = tokio::io::duplex(8192);
    let headers = "Sec-WebSocket-Protocol: YQ\r\nX-Match: other\r\nx-match: selected\r\n";
    peer.write_all(&request("/ws", headers)).await.unwrap();
    let mut selected = target("/ws", max, None);
    selected.matching_headers = Some(FxHashMap::from_iter([(
        "x-match".into(),
        "other, selected".into(),
    )]));
    let error = WebsocketTcpServerHandler::new(vec![selected])
        .setup_server_stream(Box::new(server))
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "duplicate WebSocket handshake header");
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
pub(super) async fn automatic() {
    let mut extras = invalid_headers();
    add_duplicates(&mut extras);
    for catch_all in [false, true] {
        for (extra, expected_response) in &extras {
            check_header(catch_all, extra, expected_response).await;
        }
    }
}
fn invalid_headers() -> Vec<(String, &'static str)> {
    let oversized = URL_SAFE_NO_PAD.encode(vec![0; 2049]);
    let mut extras: Vec<_> = [
        "a", "YQ=", "YQ==", "+w", "/w", "YR", "binary", "a, b", "Y Q", &oversized,
    ]
    .into_iter()
    .map(|value| (format!("Sec-WebSocket-Protocol: {value}\r\n"), ""))
    .collect();
    for (first, last) in [("YQ", "Yg"), ("YQ", ""), ("", "YQ"), ("", "")] {
        extras.push((
            format!("Sec-WebSocket-Protocol: {first}\r\nsEc-WeBsOcKeT-pRoToCoL: {last}\r\n"),
            "",
        ));
    }
    extras
}
fn add_duplicates(extras: &mut Vec<(String, &'static str)>) {
    for (duplicate, expected_response) in [
        ("Host: other.test", BAD_REQUEST_RESPONSE),
        ("Sec-WebSocket-Key: duplicate", BAD_REQUEST_RESPONSE),
        ("Connection: Upgrade", ""),
        ("Upgrade: websocket", ""),
        ("Sec-WebSocket-Version: 13", BAD_REQUEST_RESPONSE),
        ("Content-Length: 0\r\ncontent-length: 0", ""),
        (
            "Transfer-Encoding: chunked\r\ntransfer-encoding: chunked",
            "",
        ),
    ] {
        extras.push((
            format!("Sec-WebSocket-Protocol: YQ\r\n{duplicate}\r\n"),
            expected_response,
        ));
    }
}
async fn check_header(catch_all: bool, extra: &str, expected_response: &str) {
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&request("/ws", extra)).await.unwrap();
    let mut selected = target("/ws", 0, None);
    if catch_all {
        selected.matching_path = None;
    }
    assert!(
        WebsocketTcpServerHandler::new(vec![selected])
            .setup_server_stream(Box::new(server))
            .await
            .is_err(),
        "{extra}"
    );
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert_eq!(response, expected_response);
}
