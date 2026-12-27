use super::*;
pub(super) async fn overlap() {
    for (first_max, second_max) in [(0, 0), (32, 0), (0, 32)] {
        check_overlap(first_max, second_max).await;
    }
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&request("/wsYQ", "")).await.unwrap();
    let handler =
        WebsocketTcpServerHandler::new(vec![target("/ws", 32, None), target("/wsYQ", 0, None)]);
    assert!(handler.setup_server_stream(Box::new(server)).await.is_err());
}
async fn check_overlap(first_max: usize, second_max: usize) {
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&request("/ws", "")).await.unwrap();
    let mut second = target("/ws", second_max, None);
    second.handler = Box::new(PassThrough(81));
    let handler = WebsocketTcpServerHandler::new(vec![target("/ws", first_max, None), second]);
    let result = handler.setup_server_stream(Box::new(server)).await;
    if first_max == 0 && second_max == 0 {
        let TcpServerSetupResult::TcpForward {
            remote_location, ..
        } = result.unwrap()
        else {
            panic!("expected first target's TCP destination")
        };
        assert_eq!(remote_location.port(), 80);
    } else {
        assert!(result.is_err());
    }
}
pub(super) async fn candidates() {
    for excluded_by in [None, Some("path"), Some("header")] {
        check_candidate(excluded_by).await;
    }
}
fn candidate(excluded_by: Option<&str>) -> WebsocketServerTarget {
    let mut first = target("/ws", 32, None);
    if excluded_by == Some("path") {
        first.matching_path = Some("/other".into());
    } else if excluded_by == Some("header") {
        first.matching_headers = Some(FxHashMap::from_iter([("x-route".into(), "other".into())]));
    }
    first
}
async fn check_candidate(excluded_by: Option<&str>) {
    let first = candidate(excluded_by);
    let (mut peer, server) = tokio::io::duplex(8192);
    // The suffix matches structurally but is not canonical base64url.
    let mut bytes = request("/ws/admin", "");
    bytes.extend(frame(b"tail"));
    peer.write_all(&bytes).await.unwrap();
    let result = WebsocketTcpServerHandler::new(vec![first, target("/ws/admin", 0, None)])
        .setup_server_stream(Box::new(server))
        .await;
    if excluded_by.is_none() {
        assert_eq!(
            result.err().unwrap().to_string(),
            "ambiguous WebSocket early data target"
        );
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    } else {
        expect_tail(result.unwrap()).await;
    }
}
async fn expect_tail(result: TcpServerSetupResult) {
    let TcpServerSetupResult::TcpForward { mut stream, .. } = result else {
        panic!()
    };
    let mut received = [0; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"tail");
}
pub(super) async fn factory() {
    for (max, token) in [(0, "chat"), (0, "YQ"), (4, "YQ"), (4, "YWJjZGU")] {
        tokio::time::timeout(Duration::from_secs(5), async {
            check_factory(max, token).await;
        })
        .await
        .unwrap_or_else(|_| panic!("max={max}, token={token} timed out"));
    }
}
fn configured(max: usize, token: &str) -> (serde_json::Value, &'static str) {
    use serde_json::json;
    let mut selected = json!({"matching_path": "/ws", "max_early_data": max,
                "protocol": {"type": "forward", "targets": "127.0.0.1:81"}});
    let header = if max == 0 {
        selected["matching_headers"] = json!({"Sec-WebSocket-Protocol": token});
        "Sec-WebSocket-Protocol"
    } else {
        selected["early_data_header_name"] = "X-Early".into();
        "x-EARLY"
    };
    let config = json!({"type": "ws", "targets": [selected,
        {"matching_path": if max == 0 { "/ws" } else { "/other" },
            "protocol": {"type": "forward", "targets": "127.0.0.1:80"}}
    ]});
    (config, header)
}
fn handler(config: serde_json::Value) -> Box<dyn TcpServerHandler> {
    use crate::tcp::tcp_server_handler_factory::create_tcp_server_handler;
    let resolver: Arc<dyn crate::resolver::Resolver> =
        Arc::new(crate::resolver::NativeResolver::new());
    create_tcp_server_handler(
        crate::config::test_support::from_json(config).unwrap(),
        &Arc::new(ClientProxySelector::new(vec![])),
        &resolver,
        None,
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
}
async fn check_factory(max: usize, token: &str) {
    let (config, header) = configured(max, token);
    let handler = handler(config);
    let (mut peer, server) = tokio::io::duplex(8192);
    let bytes = request_tail(header, token);
    peer.write_all(&bytes).await.unwrap();
    let result = handler.setup_server_stream(Box::new(server)).await;
    if token == "YWJjZGU" {
        assert_eq!(
            result.err().unwrap().to_string(),
            "WebSocket early data exceeds configured limit"
        );
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        return;
    }
    check_forward(result.unwrap(), max).await;
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let response = ParsedHttpData::parse(&mut peer).await.unwrap();
    assert!(!response.headers.contains_key("sec-websocket-protocol"));
}
fn request_tail(header: &str, token: &str) -> Vec<u8> {
    let mut bytes = request(
        "/ws",
        &format!("{header}: {token}\r\nX-Other: a\r\nx-other: b\r\n"),
    );
    bytes.extend(frame(b"tail"));
    bytes
}
async fn check_forward(result: TcpServerSetupResult, max: usize) {
    let TcpServerSetupResult::TcpForward {
        mut stream,
        remote_location,
        ..
    } = result
    else {
        panic!()
    };
    assert_eq!(remote_location.port(), 81);
    let expected = if max == 0 {
        b"tail".as_slice()
    } else {
        b"atail"
    };
    let mut received = vec![0; expected.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, expected);
    assert!(futures::poll!(Box::pin(stream.read_u8())).is_pending());
}
