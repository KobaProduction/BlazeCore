use super::*;
use crate::async_stream::test_streams::FlushGatedStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::NativeResolver;
use crate::socks_handler::SocksTcpServerHandler;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const VALID: &str = "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
fn invalid_requests() -> [(String, &'static str); 8] {
    let valid = VALID;
    [
        (valid.replace("Upgrade: websocket\r\n", ""), "400"),
        (valid.replace("Connection: Upgrade\r\n", ""), "400"),
        (valid.replace("Host: example.com\r\n", ""), "400"),
        (valid.replace("Sec-WebSocket-Version: 13\r\n", ""), "400"),
        (valid.replace("Version: 13", "Version: 12"), "426"),
        (valid.replace("dGhlIHNhbXBsZSBub25jZQ==", "invalid"), "400"),
        (
            valid.replace("Host: example.com", "Host: example.com\r\nHost: other"),
            "400",
        ),
        (
            valid.replace("Connection: Upgrade", "Connection: keep-alive, uPgRaDe"),
            "404",
        ),
    ]
}

#[tokio::test]
async fn invalid_upgrades_receive_flushed_http_errors() {
    for (request, status) in invalid_requests() {
        check_rejection(&request, status).await;
    }
}
async fn check_rejection(request: &str, status: &str) {
    let (mut client, server) = tokio::io::duplex(2048);
    client.write_all(request.as_bytes()).await.unwrap();
    let result = WebsocketTcpServerHandler::new(vec![])
        .setup_server_stream(Box::new(FlushGatedStream::new(server)))
        .await;
    let error = result.err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        match status {
            "400" => "400 Bad Request",
            "426" => "426 Upgrade Required",
            "404" => "404 Not Found",
            _ => unreachable!(),
        }
    );
    check_response(client, status).await;
}
async fn check_response(mut client: tokio::io::DuplexStream, status: &str) {
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status}")),
        "{response}"
    );
    assert_eq!(
        response.contains("Sec-WebSocket-Version: 13"),
        status == "426"
    );
}
#[tokio::test]
async fn rejection_reports_transport_errors_instead_of_protocol_errors() {
    for buffered in [false, true] {
        let (client, server) = tokio::io::duplex(2048);
        drop(client);
        let mut stream: Box<dyn AsyncStream> = if buffered {
            Box::new(FlushGatedStream::new(server))
        } else {
            Box::new(server)
        };
        let error = reject_upgrade(&mut stream, "400 Bad Request").await;
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
}

#[tokio::test]
async fn outbound_host_defaults_to_authority_and_preserves_override() {
    for authority in ["example.com:80", "192.0.2.1:8080", "[2001:db8::1]:443"] {
        for override_host in [None, Some("front.example")] {
            check_host(authority, override_host).await;
        }
    }
}
fn make_handler(authority: &str, override_host: Option<&str>) -> Box<dyn TcpClientHandler> {
    let mut config = serde_json::json!({"type":"websocket","protocol":{"type":"noop"}});
    if let Some(host) = override_host {
        config["matching_headers"] = serde_json::json!({"hOsT":host});
    }
    let config = crate::config::test_support::from_json(config).unwrap();
    crate::tcp::tcp_client_handler_factory::create_tcp_client_handler(
        config,
        &crate::address::NetLocation::from_str(authority, None).unwrap(),
        Arc::new(NativeResolver::new()),
    )
    .unwrap()
}
async fn check_host(authority: &str, override_host: Option<&str>) {
    let (client, peer) = tokio::io::duplex(2048);
    let handler = make_handler(authority, override_host);
    let check = check_peer(peer, override_host.unwrap_or(authority));
    let (result, _) = tokio::join!(
        handler.setup_client_tcp_stream(
            Box::new(client),
            crate::address::NetLocation::UNSPECIFIED.into()
        ),
        check
    );
    assert!(result.is_err());
}

async fn check_peer(peer: tokio::io::DuplexStream, expected: &str) {
    let mut io: Box<dyn AsyncStream> = Box::new(peer);
    let parsed = ParsedHttpData::parse(&mut io).await.unwrap();
    assert_eq!(
        parsed.headers.get("host").map(String::as_str),
        Some(expected)
    );
    io.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        .await
        .unwrap();
}
fn server_handler() -> WebsocketTcpServerHandler {
    WebsocketTcpServerHandler::new(vec![WebsocketServerTarget {
        early_data: EarlyData::default(),
        matching_path: None,
        matching_headers: None,
        ping_type: WebsocketPingType::Disabled,
        // SOCKS reads the client's greeting before writing anything.
        handler: Box::new(SocksTcpServerHandler::new(
            None,
            None,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        )),
    }])
}
#[tokio::test]
async fn upgrade_response_is_flushed_before_inner_handshake() {
    let handler = server_handler();
    let (mut client, server) = tokio::io::duplex(1024);
    let setup = tokio::spawn(async move {
        handler
            .setup_server_stream(Box::new(FlushGatedStream::new(server)))
            .await
    });

    client.write_all(VALID.as_bytes()).await.unwrap();

    let mut status = [0; 12];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut status))
        .await
        .expect("upgrade response was not flushed")
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 101");
    setup.abort();
}

#[tokio::test]
async fn malformed_request_targets_are_errors_not_panics() {
    for line in [
        "GET HTTP/1.1",
        "GET  HTTP/1.1",
        "GET / a HTTP/1.1",
        "POST / HTTP/1.1",
    ] {
        let (mut client, server) = tokio::io::duplex(256);
        client
            .write_all(format!("{line}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let result = WebsocketTcpServerHandler::new(vec![])
            .setup_server_stream(Box::new(server))
            .await;
        assert!(result.is_err(), "{line}");
    }
}
