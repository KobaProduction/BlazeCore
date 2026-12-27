use super::*;
use crate::address::NetLocation;
use crate::port_forward_handler::{PortForwardClientHandler, PortForwardServerHandler};
use tokio::io::DuplexStream;
pub(super) async fn banner() {
    for header in [None, Some("Sec-WebSocket-Protocol")] {
        let (client, peer) = tokio::io::duplex(8192);
        let handler = WebsocketTcpClientHandler {
            handshake: handshake_options(32, header),
            handler: Box::new(ReadFirstClient),
        };
        let task = tokio::spawn(send_banner(peer, header));
        let location = crate::address::NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), 80);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            handler.setup_client_tcp_stream(Box::new(client), ResolvedLocation::new(location)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.early_data.as_deref(), Some(b"banner".as_slice()));
        task.await.unwrap();
    }
}
async fn send_banner(peer: DuplexStream, header: Option<&str>) -> WebsocketStream {
    let mut peer = accept(Box::new(peer), 32, header, &[]).await;
    peer.write_all(b"banner").await.unwrap();
    peer.flush().await.unwrap();
    peer
}
pub(super) async fn prefix() {
    for (max, extra) in [
        (32, ""),
        (32, "Sec-WebSocket-Protocol: \r\n"),
        (32, "Sec-WebSocket-Protocol: YQ\r\n"),
        (0, ""),
        (0, "Sec-WebSocket-Protocol: \r\n"),
        (0, "Host: other.test\r\n"),
        (0, "Sec-WebSocket-Protocol: \r\nHost: other.test\r\n"),
        (0, "Sec-WebSocket-Protocol: YQ\r\n"),
    ] {
        check_prefix(max, extra).await;
    }
}
async fn check_prefix(max: usize, extra: &str) {
    let (mut peer, server) = tokio::io::duplex(8192);
    let mut bytes = request("/ws", extra);
    bytes.extend(frame(b"framed"));
    peer.write_all(&bytes).await.unwrap();
    let handler = WebsocketTcpServerHandler::new(vec![target(
        "/ws",
        max,
        (max > 0).then_some("Sec-WebSocket-Protocol"),
    )]);
    let result = handler.setup_server_stream(Box::new(server)).await;
    if extra.contains("Host:") {
        invalid_host(result.err().unwrap(), peer).await;
        return;
    }
    let has_prefix = extra.contains("YQ");
    check_data(result.unwrap(), has_prefix, max, extra).await;
    check_response(peer, has_prefix).await;
}
async fn invalid_host(error: io::Error, mut peer: DuplexStream) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "400 Bad Request");
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert_eq!(response, BAD_REQUEST_RESPONSE);
}
async fn check_data(result: TcpServerSetupResult, has_prefix: bool, max: usize, extra: &str) {
    let TcpServerSetupResult::TcpForward { mut stream, .. } = result else {
        panic!()
    };
    let expected = if has_prefix {
        b"aframed".as_slice()
    } else {
        b"framed"
    };
    let mut data = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut data))
        .await
        .unwrap_or_else(|_| panic!("prefix read timed out: max={max}, extra={extra:?}"))
        .unwrap();
    assert_eq!(data, expected);
}
async fn check_response(peer: DuplexStream, has_prefix: bool) {
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    let response = ParsedHttpData::parse(&mut peer).await.unwrap();
    assert_eq!(
        response
            .headers
            .get("sec-websocket-protocol")
            .map(String::as_str),
        has_prefix.then_some("YQ")
    );
}

type Mismatch<'a> = (Option<&'a str>, usize, Option<&'a str>, bool);
const CASES: [Mismatch<'static>; 8] = [
    (Some("X-Early-Data"), 0, None, false),
    (Some("Sec-WebSocket-Protocol"), 0, None, false),
    (Some("Sec-WebSocket-Protocol"), 0, None, true),
    (Some("X-Early-Data"), 2048, Some("X-Other"), false),
    (None, 0, None, true),
    (None, 2048, Some("X-Early-Data"), true),
    (
        Some("Sec-WebSocket-Protocol"),
        2048,
        Some("X-Early-Data"),
        false,
    ),
    (Some("Sec-WebSocket-Protocol"), 2048, None, false),
];
pub(super) async fn mismatches() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (header, max, server_header, catch_all) in CASES {
            check_carrier(header, max, server_header, catch_all).await;
        }
    })
    .await
    .unwrap();
}
async fn check_carrier(
    header: Option<&str>,
    server_max: usize,
    server_header: Option<&str>,
    catch_all: bool,
) {
    let (client, server) = tokio::io::duplex(8192);
    let location = crate::address::NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), 80);
    let server_handler = server_handler(server_max, server_header, catch_all, location.clone());
    let mut client = connect(client, header, location).await;
    let task = tokio::spawn(receive(server_handler, server));
    let payload = [vec![0xa5; 2048], b"tail".to_vec()].concat();
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();
    let received = task.await.unwrap();
    if header == Some("Sec-WebSocket-Protocol") && server_max == 0 {
        assert_eq!(received, payload);
    } else {
        assert_eq!(received, b"tail");
    }
}

fn server_handler(
    server_max: usize,
    server_header: Option<&str>,
    catch_all: bool,
    location: NetLocation,
) -> WebsocketTcpServerHandler {
    let mut server_target = target("/ws", server_max, server_header);
    if catch_all {
        server_target.matching_path = None;
    }
    server_target.handler = Box::new(PortForwardServerHandler::new(
        vec![location],
        Arc::new(ClientProxySelector::new(vec![])),
    ));
    WebsocketTcpServerHandler::new(vec![server_target])
}
async fn connect(
    client: DuplexStream,
    header: Option<&str>,
    location: NetLocation,
) -> Box<dyn AsyncStream> {
    let client_handler = WebsocketTcpClientHandler {
        handshake: handshake_options(2048, header),
        handler: Box::new(PortForwardClientHandler),
    };
    client_handler
        .setup_client_tcp_stream(Box::new(client), ResolvedLocation::new(location))
        .await
        .unwrap()
        .client_stream
}
async fn receive(server_handler: WebsocketTcpServerHandler, server: DuplexStream) -> Vec<u8> {
    let TcpServerSetupResult::TcpForward { mut stream, .. } = server_handler
        .setup_server_stream(Box::new(server))
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    received
}
