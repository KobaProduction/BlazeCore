use super::*;
use tokio::io::DuplexStream;
pub(super) async fn validation() {
    for case in [
        "status",
        "version",
        "accept",
        "missing-accept",
        "protocol",
        "duplicate",
        "duplicate-protocol",
        "eof",
        "none",
        "echo",
    ] {
        check_case(case).await;
    }
}
async fn check_case(case: &'static str) {
    let (client, peer) = tokio::io::duplex(65536);
    let options = handshake_options(32, Some("Sec-WebSocket-Protocol"));
    let mut stream = EarlyWebsocketStream::new(Box::new(client), options);
    stream.write_all(b"early").await.unwrap();
    let task = tokio::spawn(send_response(peer, case));
    if matches!(case, "none" | "echo") {
        stream.flush().await.unwrap();
        let mut received = vec![0; 24000];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
            .await
            .unwrap_or_else(|_| panic!("response read timed out: {case}"))
            .unwrap();
        assert_eq!(received, vec![0x33; 24000]);
    } else {
        check_error(stream, case).await;
    }
    task.await.unwrap();
}
async fn check_error(mut stream: EarlyWebsocketStream, case: &str) {
    let first = stream.flush().await.unwrap_err().to_string();
    let expected = match case {
        "status" | "version" => "Bad websocket response status",
        "accept" => "incorrect websocket key response",
        "missing-accept" => "missing websocket key response",
        "protocol" => "unexpected WebSocket subprotocol",
        "duplicate" | "duplicate-protocol" => "duplicate WebSocket response header",
        "eof" => "EOF while reading",
        _ => unreachable!(),
    };
    assert!(first.contains(expected), "{case}: {first}");
    assert_eq!(stream.flush().await.unwrap_err().to_string(), first);
    assert_eq!(stream.write(b"later").await.unwrap_err().to_string(), first);
}

async fn send_response(peer: DuplexStream, case: &str) {
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let parsed = ParsedHttpData::parse(&mut peer).await.unwrap();
    if case == "eof" {
        return;
    }
    let accept = key(case, &parsed);
    let extra = extra_headers(case, &accept, &parsed);
    let accept_header = if case == "missing-accept" {
        String::new()
    } else {
        format!("Sec-WebSocket-Accept: {accept}\r\n")
    };
    let mut response = response_bytes(case, accept_header, extra);
    response.extend(frame(&vec![0x33; 24000]));
    peer.write_all(&response).await.unwrap();
}
fn key(case: &str, parsed: &ParsedHttpData) -> String {
    if case == "accept" {
        "wrong".into()
    } else {
        create_websocket_key_response(parsed.headers["sec-websocket-key"].clone())
    }
}
fn extra_headers(case: &str, accept: &str, parsed: &ParsedHttpData) -> String {
    match case {
        "protocol" => "Sec-WebSocket-Protocol: wrong\r\n".into(),
        "duplicate" => format!("Sec-WebSocket-Accept: {accept}\r\n"),
        "duplicate-protocol" => format!(
            "Sec-WebSocket-Protocol: {}\r\n",
            parsed.headers["sec-websocket-protocol"]
        )
        .repeat(2),
        "echo" => format!(
            "Sec-WebSocket-Protocol: {}\r\n",
            parsed.headers["sec-websocket-protocol"]
        ),
        _ => String::new(),
    }
}
fn response_bytes(case: &str, accept_header: String, extra: String) -> Vec<u8> {
    let status = if case == "status" { "1010" } else { "101" };
    let version = if case == "version" {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    };
    format!(
        concat!(
            "{version} {status} Switching Protocols\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "{accept_header}",
            "{extra}\r\n",
        ),
        status = status,
        version = version,
        accept_header = accept_header,
        extra = extra,
    )
    .into_bytes()
}
pub(super) async fn eager() {
    for case in [
        "status",
        "accept",
        "duplicate-accept",
        "duplicate-protocol",
        "valid",
    ] {
        check_eager(case).await;
    }
}
async fn check_eager(case: &'static str) {
    let (client, peer) = tokio::io::duplex(8192);
    let handler = WebsocketTcpClientHandler {
        handshake: handshake_options(0, None),
        handler: Box::new(crate::port_forward_handler::PortForwardClientHandler),
    };
    let task = tokio::spawn(eager_response(peer, case));
    let result = handler.setup_client_stream_common(Box::new(client)).await;
    if case == "valid" {
        assert!(result.is_ok());
    } else {
        let expected = match case {
            "status" => "Bad websocket response status",
            "accept" => "incorrect websocket key response",
            _ => "duplicate WebSocket response header",
        };
        assert_eq!(result.err().unwrap().to_string(), expected);
    }
    task.await.unwrap();
}

async fn eager_response(peer: DuplexStream, case: &str) -> Box<dyn AsyncStream> {
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let parsed = ParsedHttpData::parse(&mut peer).await.unwrap();
    assert_eq!(parsed.first_line, "GET /ws HTTP/1.1");
    assert!(!parsed.headers.contains_key("sec-websocket-protocol"));
    let accept = key(case, &parsed);
    let status = if case == "status" { "1010" } else { "101" };
    let extra = match case {
        "duplicate-accept" => format!("Sec-WebSocket-Accept: {accept}\r\n"),
        "duplicate-protocol" => "Sec-WebSocket-Protocol: chat\r\n".repeat(2),
        _ => String::new(),
    };
    let response = format!(
        "HTTP/1.1 {status} Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra}\r\n"
    );
    peer.write_all(response.as_bytes()).await.unwrap();
    peer
}
const INVALID_UPGRADE: Option<&str> = Some("missing or invalid WebSocket Upgrade header");
const INVALID_CONNECTION: Option<&str> = Some("missing or invalid WebSocket Connection header");
const TOKENS: [(&str, Option<&str>); 12] = [
    ("", INVALID_UPGRADE),
    ("Connection: Upgrade\r\n", INVALID_UPGRADE),
    ("Upgrade: h2c\r\nConnection: Upgrade\r\n", INVALID_UPGRADE),
    (
        "Upgrade: websocket-extra\r\nConnection: Upgrade\r\n",
        INVALID_UPGRADE,
    ),
    ("Upgrade: \r\nConnection: Upgrade\r\n", INVALID_UPGRADE),
    ("Upgrade: websocket\r\n", INVALID_CONNECTION),
    (
        "Upgrade: websocket\r\nConnection: keep-alive\r\n",
        INVALID_CONNECTION,
    ),
    (
        "Upgrade: websocket\r\nConnection: not-upgrade\r\n",
        INVALID_CONNECTION,
    ),
    ("Upgrade: websocket\r\nConnection: \r\n", INVALID_CONNECTION),
    ("Upgrade: websocket\r\nConnection: Upgrade\r\n", None),
    (
        "uPgRaDe: h2c, WeBsOcKeT\r\ncOnNeCtIoN: keep-alive, UpGrAdE\r\n",
        None,
    ),
    (
        "Upgrade: h2c\r\nupgrade: websocket\r\nConnection: keep-alive\r\nconnection: Upgrade\r\n",
        None,
    ),
];
pub(super) async fn tokens() {
    for max_early_data in [0, 32] {
        for (headers, expected_error) in TOKENS {
            tokio::time::timeout(Duration::from_secs(3), async {
                let (client, peer) = tokio::io::duplex(8192);
                let server_handshake = handshake(peer, max_early_data, headers);
                let client_exchange = exchange(client, max_early_data);
                let (result, _peer) = tokio::join!(client_exchange, server_handshake);
                match expected_error {
                    Some(expected) => assert_eq!(result.unwrap_err().to_string(), expected),
                    None => result.unwrap(),
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("upgrade timed out: max={max_early_data}, headers={headers:?}")
            });
        }
    }
}

async fn handshake(
    peer: DuplexStream,
    max_early_data: usize,
    headers: &str,
) -> Box<dyn AsyncStream> {
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let parsed = ParsedHttpData::parse(&mut peer).await.unwrap();
    assert_eq!(
        parsed
            .headers
            .get("sec-websocket-protocol")
            .map(String::as_str),
        (max_early_data > 0).then_some("ZWFybHk")
    );
    let accept = create_websocket_key_response(parsed.headers["sec-websocket-key"].clone());
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {accept}\r\n{headers}\r\n"
    )
    .into_bytes();
    response.extend(frame(b"reply"));
    peer.write_all(&response).await.unwrap();
    peer
}
async fn exchange(client: DuplexStream, max_early_data: usize) -> io::Result<()> {
    let handler = WebsocketTcpClientHandler {
        handshake: handshake_options(max_early_data, Some("Sec-WebSocket-Protocol")),
        handler: Box::new(crate::port_forward_handler::PortForwardClientHandler),
    };
    let mut stream = handler
        .setup_client_stream_common(Box::new(FlushGatedStream::new(client)))
        .await?;
    if max_early_data > 0 {
        stream.write_all(b"early").await?;
        stream.flush().await?;
    }
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"reply");
    Ok::<_, io::Error>(())
}
