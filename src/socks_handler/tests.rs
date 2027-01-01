#[cfg(target_family = "unix")]
mod unix;
mod wildcard;
use super::*;
use crate::async_stream::test_streams::FlushGatedStream;
use crate::resolver::NativeResolver;
use std::io;
use std::time::Duration;
use tokio::io::DuplexStream;

#[cfg(target_family = "unix")]
#[tokio::test]
async fn unix_socks_and_mixed_udp_associations_relay_only_on_loopback() {
    tokio::time::timeout(Duration::from_secs(10), unix::exercise())
        .await
        .unwrap();
}
#[tokio::test]
async fn wildcard_udp_replies_use_control_local_address_through_wrappers() {
    tokio::time::timeout(Duration::from_secs(10), wildcard::exercise())
        .await
        .unwrap();
}
/// RFC 1929 request carrying `credentials()`.
const AUTH_REQUEST: &[u8] = b"\x01\x04user\x04pass";
/// CONNECT request for `destination()`.
const CONNECT_REQUEST: &[u8] = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb";
/// CONNECT success reply with bound address 127.0.0.1:0.
const CONNECT_REPLY: &[u8] = b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00";

fn credentials() -> Option<(String, String)> {
    Some(("user".to_string(), "pass".to_string()))
}

#[test]
fn socks_client_credentials_encode_byte_boundaries() {
    let unauthenticated = SocksTcpClientHandler::from_credentials(None, None).unwrap();
    assert_eq!(unauthenticated.method, METHOD_NONE);
    assert!(unauthenticated.auth_request.is_none());

    let maximum = format!("{}x", "é".repeat(127));
    for (username, password) in [("u", "p"), (maximum.as_str(), maximum.as_str())] {
        let client =
            SocksTcpClientHandler::from_credentials(Some(username), Some(password)).unwrap();
        assert_eq!(client.method, METHOD_USERNAME);
        let request = client.auth_request.unwrap();
        let password_offset = 2 + username.len();
        assert_eq!(request[..2], [VER_AUTH, username.len() as u8]);
        assert_eq!(&request[2..password_offset], username.as_bytes());
        assert_eq!(request[password_offset], password.len() as u8);
        assert_eq!(&request[password_offset + 1..], password.as_bytes());
    }
}

#[test]
fn socks_client_credentials_reject_invalid_pairs_before_encoding() {
    let oversized = "é".repeat(128);
    let partial = "SOCKS5 client username and password must both be provided";
    let length = "SOCKS5 client username and password must each contain 1 to 255 bytes";
    for (username, password, expected) in [
        (None, Some("password"), partial),
        (Some("username"), None, partial),
        (Some(""), Some("password"), length),
        (Some("username"), Some(""), length),
        (Some(oversized.as_str()), Some("password"), length),
        (Some("username"), Some(oversized.as_str()), length),
    ] {
        let error = SocksTcpClientHandler::from_credentials(username, password).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), expected);
    }
}

fn destination() -> NetLocation {
    NetLocation::from_str("example.com:443", None).unwrap()
}

fn server_handler(auth_info: Option<(String, String)>) -> SocksTcpServerHandler {
    SocksTcpServerHandler::new(
        auth_info,
        None,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(NativeResolver::new()),
        &crate::resources::test_support::new_scope(Default::default()),
    )
}

/// Fails the test instead of hanging when a handshake step stalls.
async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("handshake step stalled")
}

async fn read_bytes(stream: &mut DuplexStream, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bounded(stream.read_exact(&mut bytes)).await.unwrap();
    bytes
}

#[tokio::test]
async fn negative_negotiation_replies_are_flushed_before_close() {
    for (auth, request, expected) in negative_requests() {
        check_negative(auth, request, expected).await;
    }
}
type NegativeRequest = (Option<(String, String)>, Vec<u8>, Vec<u8>);
fn negative_requests() -> Vec<NegativeRequest> {
    let mut requests = vec![
        (None, vec![5, 1, 2], vec![5, 255]),
        (None, vec![5, 0], vec![5, 255]),
        (credentials(), vec![5, 1, 0], vec![5, 255]),
    ];
    requests.extend(invalid_auth());
    requests.push((
        None,
        b"\x05\x01\x00\x05\x02\x00".to_vec(),
        [vec![5, 0], build_error_response(7)].concat(),
    ));
    requests
}
fn invalid_auth() -> Vec<NegativeRequest> {
    [
        b"\x05\x01\x02\x02\x04user\x04pass".to_vec(),
        b"\x05\x01\x02\x01\x00".to_vec(),
        b"\x05\x01\x02\x01\x04user\x00".to_vec(),
        b"\x05\x01\x02\x01\x04user\x04fail".to_vec(),
    ]
    .into_iter()
    .map(|request| (credentials(), request, vec![5, 2, 1, 1]))
    .collect()
}
async fn check_negative(auth: Option<(String, String)>, request: Vec<u8>, expected: Vec<u8>) {
    let (mut client, stream) = tokio::io::duplex(1024);
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(
        bounded(server_handler(auth).setup_server_stream(Box::new(FlushGatedStream::new(stream))))
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let mut received = Vec::new();
    bounded(client.read_to_end(&mut received)).await.unwrap();
    assert_eq!(received, expected);
}
#[test]
fn hostname_lengths_do_not_wrap() {
    let valid = NetLocation::new(Address::Hostname("a".repeat(255)), 53);
    let invalid = NetLocation::new(Address::Hostname("a".repeat(256)), 53);
    assert_eq!(write_location_to_vec(&valid).unwrap()[1], 255);
    assert_eq!(
        write_location_to_vec(&invalid).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn server_flushes_each_negotiation_reply() {
    for auth_info in [None, credentials()] {
        let with_auth = auth_info.is_some();
        let (mut client, server_stream) = tokio::io::duplex(1024);
        let setup = tokio::spawn(async move {
            server_handler(auth_info)
                .setup_server_stream(Box::new(FlushGatedStream::new(server_stream)))
                .await
        });

        authenticate_server(&mut client, with_auth).await;
        client.write_all(CONNECT_REQUEST).await.unwrap();

        let TcpServerSetupResult::TcpForward {
            remote_location, ..
        } = bounded(setup).await.unwrap().unwrap().into_setup()
        else {
            panic!("expected TCP forwarding");
        };
        assert_eq!(remote_location, destination());
    }
}
async fn authenticate_server(client: &mut DuplexStream, with_auth: bool) {
    let method = if with_auth {
        METHOD_USERNAME
    } else {
        METHOD_NONE
    };
    client.write_all(&[VER_SOCKS5, 1, method]).await.unwrap();
    assert_eq!(read_bytes(client, 2).await, [VER_SOCKS5, method]);
    if with_auth {
        client.write_all(AUTH_REQUEST).await.unwrap();
        assert_eq!(read_bytes(client, 2).await, [VER_AUTH, RESULT_SUCCESS]);
    }
}

#[tokio::test]
async fn server_flushes_command_not_supported_reply() {
    let (mut client, server_stream) = tokio::io::duplex(1024);
    let setup = tokio::spawn(async move {
        server_handler(None)
            .setup_server_stream(Box::new(FlushGatedStream::new(server_stream)))
            .await
    });

    negotiate_none(&mut client).await;
    client
        .write_all(&[VER_SOCKS5, CMD_UDP_ASSOCIATE, 0])
        .await
        .unwrap();
    assert_eq!(
        read_bytes(&mut client, 10).await,
        build_error_response(REPLY_COMMAND_NOT_SUPPORTED)
    );
    let error = bounded(setup).await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}
async fn negotiate_none(client: &mut DuplexStream) {
    client
        .write_all(&[VER_SOCKS5, 1, METHOD_NONE])
        .await
        .unwrap();
    read_bytes(client, 2).await;
}
#[tokio::test]
async fn server_flushes_udp_bind_failure_reply() {
    // Binding the UDP relay to TEST-NET-1 fails unless the host assigns it or allows
    // non-local binds.
    if std::net::UdpSocket::bind("192.0.2.1:0").is_ok() {
        eprintln!("skipping: 192.0.2.1 is bindable on this host");
        return;
    }

    let (mut client, server_stream) = tokio::io::duplex(1024);
    let setup = spawn_failing_relay(server_stream);
    negotiate_none(&mut client).await;
    client
        .write_all(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    assert_eq!(
        read_bytes(&mut client, 10).await,
        build_error_response(REPLY_GENERAL_FAILURE)
    );
    assert!(bounded(setup).await.unwrap().is_err());
}
fn spawn_failing_relay(
    server_stream: DuplexStream,
) -> tokio::task::JoinHandle<io::Result<TcpServerSetupResult>> {
    tokio::spawn(async move {
        SocksTcpServerHandler::new(
            None,
            Some("192.0.2.1".parse().unwrap()),
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .setup_server_stream(Box::new(
            FlushGatedStream::new(server_stream).with_peer_addr("127.0.0.1:1234".parse().unwrap()),
        ))
        .await
    })
}
fn spawn_client(
    auth_info: Option<(String, String)>,
    stream: Box<dyn AsyncStream>,
) -> tokio::task::JoinHandle<io::Result<TcpClientSetupResult>> {
    tokio::spawn(async move {
        SocksTcpClientHandler::new(auth_info)?
            .setup_client_tcp_stream(stream, destination().into())
            .await
    })
}

async fn assert_nothing_sent(stream: &mut DuplexStream) {
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut byte)).await;
    assert!(read.is_err(), "client sent data before the previous reply");
}

#[tokio::test]
async fn client_waits_for_each_negotiation_reply() {
    for auth_info in [None, credentials()] {
        let with_auth = auth_info.is_some();
        let (client_stream, mut server) = tokio::io::duplex(1024);
        let setup = spawn_client(auth_info, Box::new(client_stream));

        accept_method(&mut server, with_auth).await;
        accept_connect(&mut server).await;
        let result = bounded(setup).await.unwrap().unwrap();
        assert_eq!(result.early_data.as_deref(), Some(&b"banner"[..]));
    }
}
async fn accept_method(server: &mut DuplexStream, with_auth: bool) {
    let method = if with_auth {
        METHOD_USERNAME
    } else {
        METHOD_NONE
    };
    assert_eq!(read_bytes(server, 3).await, [VER_SOCKS5, 1, method]);
    assert_nothing_sent(server).await;
    server.write_all(&[VER_SOCKS5, method]).await.unwrap();

    if with_auth {
        assert_eq!(read_bytes(server, AUTH_REQUEST.len()).await, AUTH_REQUEST);
        assert_nothing_sent(server).await;
        server.write_all(&[VER_AUTH, RESULT_SUCCESS]).await.unwrap();
    }
}
async fn accept_connect(server: &mut DuplexStream) {
    assert_eq!(
        read_bytes(server, CONNECT_REQUEST.len()).await,
        CONNECT_REQUEST
    );
    // Bytes after the CONNECT reply belong to the tunnel.
    server
        .write_all(&[CONNECT_REPLY, b"banner"].concat())
        .await
        .unwrap();
}
#[tokio::test]
async fn client_classifies_only_complete_connect_rejections() {
    let mut valid = CONNECT_REPLY.to_vec();
    valid[1] = 5;
    let mut invalid_reserved = valid.clone();
    invalid_reserved[2] = 1;
    let truncated = &valid[..valid.len() - 1];
    for (reply, rejected) in [
        (valid.as_slice(), true),
        (invalid_reserved.as_slice(), false),
        (truncated, false),
    ] {
        let error = reject_connect(reply).await;
        check_rejection(error, rejected);
    }
}
async fn reject_connect(reply: &[u8]) -> io::Error {
    let (client, mut server) = tokio::io::duplex(1024);
    let setup = spawn_client(None, Box::new(client));
    read_bytes(&mut server, 3).await;
    server.write_all(&[VER_SOCKS5, METHOD_NONE]).await.unwrap();
    read_bytes(&mut server, CONNECT_REQUEST.len()).await;
    server.write_all(reply).await.unwrap();
    server.shutdown().await.unwrap();
    bounded(setup).await.unwrap().err().unwrap()
}
fn check_rejection(error: io::Error, rejected: bool) {
    assert_eq!(
        error
            .get_ref()
            .is_some_and(|error| error.is::<SocksRejection>()),
        rejected,
        "{error}"
    );
    if rejected {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "SOCKS server connect command failed: error 5"
        );
    }
}
#[tokio::test]
async fn client_rejects_unoffered_methods_without_sending_more() {
    for (auth_info, selected_method) in [
        (None, METHOD_INVALID),
        (None, METHOD_USERNAME),
        (credentials(), METHOD_INVALID),
        (credentials(), METHOD_NONE),
    ] {
        check_unoffered(auth_info, selected_method).await;
    }
}
async fn check_unoffered(auth_info: Option<(String, String)>, selected_method: u8) {
    let (client_stream, mut server) = tokio::io::duplex(1024);
    let setup = spawn_client(auth_info, Box::new(client_stream));

    read_bytes(&mut server, 3).await;
    server
        .write_all(&[VER_SOCKS5, selected_method])
        .await
        .unwrap();

    let error = bounded(setup).await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let mut rest = Vec::new();
    bounded(server.read_to_end(&mut rest)).await.unwrap();
    assert!(rest.is_empty());
}
#[tokio::test]
async fn client_stops_after_rejected_credentials() {
    let (client_stream, mut server) = tokio::io::duplex(1024);
    let setup = spawn_client(credentials(), Box::new(client_stream));

    read_bytes(&mut server, 3).await;
    server
        .write_all(&[VER_SOCKS5, METHOD_USERNAME])
        .await
        .unwrap();
    read_bytes(&mut server, AUTH_REQUEST.len()).await;
    server.write_all(&[VER_AUTH, 0x01]).await.unwrap();

    let error = bounded(setup).await.unwrap().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let mut rest = Vec::new();
    bounded(server.read_to_end(&mut rest)).await.unwrap();
    assert!(
        rest.is_empty(),
        "client sent CONNECT after failed authentication"
    );
}

#[tokio::test]
async fn client_reads_replies_split_across_writes() {
    let (client_stream, mut server) = tokio::io::duplex(1024);
    let setup = spawn_client(credentials(), Box::new(client_stream));

    for (request_len, reply) in [
        (3, &[VER_SOCKS5, METHOD_USERNAME][..]),
        (AUTH_REQUEST.len(), &[VER_AUTH, RESULT_SUCCESS][..]),
        (CONNECT_REQUEST.len(), CONNECT_REPLY),
    ] {
        read_bytes(&mut server, request_len).await;
        for byte in reply {
            server.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    }

    let result = bounded(setup).await.unwrap().unwrap();
    assert!(result.early_data.is_none());
}

#[tokio::test]
async fn client_and_server_handshake_over_flush_gated_transport() {
    for auth_info in [None, credentials()] {
        let (client_stream, server_stream) = tokio::io::duplex(1024);
        let client = spawn_client(
            auth_info.clone(),
            Box::new(FlushGatedStream::new(client_stream)),
        );
        let handler = server_handler(auth_info);
        acknowledge(handler, server_stream).await;
        let result = bounded(client).await.unwrap().unwrap();
        assert!(result.early_data.is_none());
    }
}
async fn acknowledge(handler: SocksTcpServerHandler, server_stream: DuplexStream) {
    let server = handler.setup_server_stream(Box::new(FlushGatedStream::new(server_stream)));

    let TcpServerSetupResult::TcpForward {
        remote_location,
        stream: mut tunnel,
        connection_success_response: Some(response),
        ..
    } = bounded(server).await.unwrap().into_setup()
    else {
        panic!("expected TCP forwarding with a deferred CONNECT reply");
    };
    assert_eq!(remote_location, destination());

    // The TCP server sends the CONNECT reply once the upstream connection is set up.
    tunnel.write_all(&response).await.unwrap();
    tunnel.flush().await.unwrap();
}
