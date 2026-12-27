use super::*;
use crate::address::NetLocation;
use crate::resolver::NativeResolver;
use std::io::ErrorKind;
use tokio::io::AsyncReadExt;

fn handler() -> TrojanTcpHandler {
    TrojanTcpHandler::new_server(
        "password",
        &None,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(NativeResolver::new()),
        &crate::resources::test_support::new_scope(Default::default()),
    )
}

fn request(location: &NetLocation) -> Vec<u8> {
    // SHA-224("password"), independently fixed to verify client wire encoding too.
    let mut request = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01".to_vec();
    request.extend_from_slice(&write_location_to_vec(location).unwrap());
    request.extend_from_slice(b"\r\n");
    request
}

#[tokio::test]
async fn ordinary_connect_preserves_coalesced_payload() {
    let location = NetLocation::from_str("example.com:443", None).unwrap();
    let mut request = request(&location);
    request.extend_from_slice(b"payload");
    let (mut client, server) = tokio::io::duplex(1024);
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();
    let result = handler()
        .setup_server_stream(Box::new(server))
        .await
        .unwrap();
    assert_forward(result, location)
}
fn assert_forward(result: TcpServerSetupResult, location: NetLocation) {
    let TcpServerSetupResult::TcpForward {
        remote_location,
        initial_remote_data,
        connection_success_response,
        need_initial_flush,
        ..
    } = result
    else {
        panic!("expected TCP forwarding");
    };
    assert_eq!(remote_location, location);
    assert_eq!(initial_remote_data.as_deref(), Some(&b"payload"[..]));
    assert!(connection_success_response.is_none());
    assert!(!need_initial_flush);
}

#[tokio::test]
async fn client_emits_hash_connect_address_and_suffix() {
    let location = NetLocation::from_str("example.com:443", None).unwrap();
    let (client, mut server) = tokio::io::duplex(1024);
    let result = TrojanTcpHandler::new_client("password", &None)
        .setup_client_tcp_stream(Box::new(client), location.clone().into())
        .await
        .unwrap();
    assert!(result.early_data.is_none());
    drop(result);
    let expected = request(&location);
    let mut bytes = Vec::new();
    server.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
}

#[tokio::test]
async fn malformed_requests_never_produce_forwarding_work() {
    for (request, kind) in invalid_requests() {
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            handler()
                .setup_server_stream(Box::new(server))
                .await
                .err()
                .unwrap()
                .kind(),
            kind
        );
    }
}
fn invalid_requests() -> Vec<(Vec<u8>, ErrorKind)> {
    let valid = request(&NetLocation::from_str("example.com:443", None).unwrap());
    let mut cases = vec![(b"short\r\n".to_vec(), ErrorKind::Other)];
    let mut wrong_hash = valid.clone();
    wrong_hash[0] = b'0';
    cases.push((wrong_hash, ErrorKind::Other));
    for command in [CMD_UDP_ASSOCIATE, 0xff] {
        let mut request = valid.clone();
        request[58] = command;
        cases.push((request, ErrorKind::InvalidInput));
    }
    let mut bad_address = valid.clone();
    bad_address[59] = 0xff;
    cases.push((bad_address, ErrorKind::InvalidInput));
    cases.push((valid[..62].to_vec(), ErrorKind::ConnectionAborted));
    let mut bad_suffix = valid;
    *bad_suffix.last_mut().unwrap() = b'x';
    cases.push((bad_suffix, ErrorKind::Other));
    cases
}
#[tokio::test]
async fn dropping_unpolled_mux_session_releases_transport() {
    let location = NetLocation::new(
        Address::Hostname(MUX_DESTINATION_HOST.into()),
        MUX_DESTINATION_PORT,
    );
    let (mut client, server) = tokio::io::duplex(1024);
    client.write_all(&request(&location)).await.unwrap();
    client.shutdown().await.unwrap();
    let TcpServerSetupResult::Session(session) = handler()
        .setup_server_stream(Box::new(server))
        .await
        .unwrap()
    else {
        panic!("expected multiplexed session");
    };
    drop(session);
    assert_closed(client).await;
}
async fn assert_closed(mut client: tokio::io::DuplexStream) {
    let mut byte = [0];
    let read = std::pin::pin!(client.read(&mut byte));
    assert!(matches!(
        futures::poll!(read),
        std::task::Poll::Ready(Ok(0))
    ));
}
