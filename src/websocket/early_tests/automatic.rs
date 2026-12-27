use super::*;
pub(super) async fn selection() {
    for selector_first in [None, Some(true), Some(false)] {
        for extra in [
            "",
            "Sec-WebSocket-Protocol: \r\n",
            "Sec-WebSocket-Protocol: chat\r\n",
            "Sec-WebSocket-Protocol: YQ\r\n",
            "Sec-WebSocket-Protocol: YQ\r\nsec-websocket-protocol: \r\n",
            "Sec-WebSocket-Protocol: \r\nsec-websocket-protocol: \r\n",
        ] {
            check_selection(selector_first, extra).await;
        }
    }
}
fn targets(selector_first: Option<bool>) -> Vec<WebsocketServerTarget> {
    let mut targets = vec![target("/ws", 0, None), target("/ws", 0, None)];
    targets[1].matching_path = None;
    if let Some(first) = selector_first {
        let selected = &mut targets[usize::from(!first)];
        selected.matching_headers = Some(FxHashMap::from_iter([(
            "sec-websocket-protocol".into(),
            "chat".into(),
        )]));
        selected.handler = Box::new(PassThrough(81));
    }
    targets
}
async fn check_selection(selector_first: Option<bool>, extra: &str) {
    let targets = targets(selector_first);
    let plain = extra.is_empty() || extra == "Sec-WebSocket-Protocol: \r\n";
    let static_token = extra == "Sec-WebSocket-Protocol: chat\r\n";
    let selected_static = selector_first == Some(true) && static_token;
    let ambiguous =
        !plain && (selector_first.is_none() || (selector_first == Some(false) && static_token));
    let duplicate = extra.contains("sec-websocket-protocol:");
    let (peer, result) = setup(targets, extra).await;
    if ambiguous || duplicate {
        check_rejection(result, peer, ambiguous).await;
        return;
    }
    let port = if selected_static { 81 } else { 80 };
    let with_prefix = !plain && !selected_static;
    let stream = forward(result.unwrap(), port);
    check_data(stream, with_prefix, selector_first, extra).await;
    check_response(peer, with_prefix).await;
}
async fn setup(
    targets: Vec<WebsocketServerTarget>,
    extra: &str,
) -> (tokio::io::DuplexStream, io::Result<TcpServerSetupResult>) {
    let (mut peer, server) = tokio::io::duplex(8192);
    let mut bytes = request("/ws", extra);
    bytes.extend(frame(b"tail"));
    peer.write_all(&bytes).await.unwrap();
    let result = WebsocketTcpServerHandler::new(targets)
        .setup_server_stream(Box::new(server))
        .await;
    (peer, result)
}
async fn check_rejection(
    result: io::Result<TcpServerSetupResult>,
    mut peer: tokio::io::DuplexStream,
    ambiguous: bool,
) {
    let error = result.err().unwrap();
    assert_eq!(
        error.to_string(),
        if ambiguous {
            "ambiguous WebSocket early data target"
        } else {
            "duplicate WebSocket handshake header"
        }
    );
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
fn forward(result: TcpServerSetupResult, port: u16) -> Box<dyn AsyncStream> {
    let TcpServerSetupResult::TcpForward {
        stream,
        remote_location,
        ..
    } = result
    else {
        panic!()
    };
    assert_eq!(remote_location.port(), port);
    stream
}
async fn check_data(
    mut stream: Box<dyn AsyncStream>,
    with_prefix: bool,
    selector_first: Option<bool>,
    extra: &str,
) {
    let expected = if with_prefix {
        b"atail".as_slice()
    } else {
        b"tail"
    };
    let mut received = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .unwrap_or_else(|_| panic!("selector_first={selector_first:?}, extra={extra:?} timed out"))
        .unwrap();
    assert_eq!(received, expected);
}
async fn check_response(peer: tokio::io::DuplexStream, with_prefix: bool) {
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let response = ParsedHttpData::parse(&mut peer).await.unwrap();
    assert_eq!(
        response
            .headers
            .get("sec-websocket-protocol")
            .map(String::as_str),
        with_prefix.then_some("YQ")
    );
}
