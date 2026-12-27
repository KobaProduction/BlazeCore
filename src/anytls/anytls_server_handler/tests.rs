use super::*;
use crate::address::Address;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::NativeResolver;
use std::io::ErrorKind;
use std::time::Duration;
use tokio::io::AsyncReadExt;

use crate::anytls::password_hash as compute_password_hash;

fn handler(fallback: Option<NetLocation>) -> AnyTlsServerHandler {
    AnyTlsServerHandler::new(
        vec![("alice".into(), "secret123".into())],
        PaddingFactory::default_factory(),
        ServerRoutes::new(
            Arc::new(NativeResolver::new()),
            Arc::new(ClientProxySelector::new(Vec::new())),
            false,
        ),
        fallback,
        &crate::resources::test_support::new_scope(Default::default()),
    )
}

#[tokio::test]
async fn invalid_credentials_are_rejected_at_both_authentication_stages() {
    for corrupt_index in [0, 8] {
        let mut auth = compute_password_hash("secret123");
        auth[corrupt_index] ^= 1;
        let (io, mut peer) = tokio::io::duplex(1024);
        let offered = if corrupt_index == 0 { 8 } else { 32 };
        peer.write_all(&auth[..offered]).await.unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            handler(None).setup_server_stream(Box::new(io)),
        )
        .await
        .expect("authentication waited for more bytes")
        .err()
        .expect("invalid credentials created a session");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }
}

#[tokio::test]
async fn complete_authentication_and_padding_are_required_for_a_session() {
    let mut auth = compute_password_hash("secret123").to_vec();
    auth.extend_from_slice(&[0, 3, 1, 2, 3]);
    check_truncation(&auth).await;
    let (io, mut peer) = tokio::io::duplex(1024);
    peer.write_all(&auth).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        handler(None).setup_server_stream(Box::new(io)),
    )
    .await
    .expect("complete authentication stalled")
    .unwrap();
    let TcpServerSetupResult::Session(session) = result else {
        panic!("valid credentials did not create a session");
    };
    drop(session);
    let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0; 1]))
        .await
        .expect("unpolled session retained the stream");
    assert_eq!(read.unwrap(), 0);
}
async fn check_truncation(auth: &[u8]) {
    for len in 0..auth.len() {
        let (io, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&auth[..len]).await.unwrap();
        peer.shutdown().await.unwrap();
        let error = handler(None)
            .setup_server_stream(Box::new(io))
            .await
            .err()
            .expect("truncated authentication created a session");
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "len={len}");
    }
}
#[tokio::test]
async fn fallback_preserves_bytes_and_session_owns_both_connections() {
    for corrupt_index in [0, 8] {
        for start_session in [false, true] {
            let check = fallback_exchange(corrupt_index, start_session);
            tokio::time::timeout(Duration::from_secs(2), check)
                .await
                .unwrap_or_else(|_| {
                    panic!("corrupt_index={corrupt_index}, running={start_session}")
                });
        }
    }
}

async fn fallback_exchange(corrupt_index: usize, start_session: bool) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let fallback = fallback_location(&listener);
    let (mut peer, flight, result) = setup_fallback(corrupt_index, fallback).await;
    let TcpServerSetupResult::Session(mut session) = result else {
        panic!("expected fallback session");
    };
    let (mut remote, _) = listener.accept().await.unwrap();
    check_flight(&mut remote, &flight).await;
    if start_session {
        let exchange = exchange(&mut peer, &mut remote);
        tokio::select! {
            () = &mut session => panic!("fallback ended before the exchange"),
            () = exchange => {},
        }
    }
    drop(session);
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
}
fn fallback_location(listener: &tokio::net::TcpListener) -> NetLocation {
    NetLocation::new(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        listener.local_addr().unwrap().port(),
    )
}
async fn check_flight(remote: &mut tokio::net::TcpStream, flight: &[u8]) {
    let mut received = vec![0; flight.len()];
    remote.read_exact(&mut received).await.unwrap();
    assert_eq!(received, flight);
}
async fn exchange(peer: &mut tokio::io::DuplexStream, remote: &mut tokio::net::TcpStream) {
    peer.write_all(b"live").await.unwrap();
    let mut received = [0; 4];
    remote.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"live");
    remote.write_all(b"back").await.unwrap();
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"back");
}
async fn setup_fallback(
    corrupt_index: usize,
    fallback: NetLocation,
) -> (tokio::io::DuplexStream, Vec<u8>, TcpServerSetupResult) {
    let mut flight = compute_password_hash("secret123").to_vec();
    flight[corrupt_index] ^= 1;
    flight.extend_from_slice(b"buffered");
    let (io, mut peer) = tokio::io::duplex(1024);
    peer.write_all(&flight).await.unwrap();
    let result = handler(Some(fallback))
        .setup_server_stream(Box::new(io))
        .await
        .unwrap();
    (peer, flight, result)
}
#[tokio::test]
async fn authentication_accepts_full_u16_padding_with_fragmented_input() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (io, peer) = tokio::io::duplex(127);
        let sending = tokio::spawn(send_padding(peer));
        let result = handler(None)
            .setup_server_stream(Box::new(io))
            .await
            .unwrap();
        assert!(matches!(result, TcpServerSetupResult::Session(_)));
        drop(result);
        let mut peer = sending.await.unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}
async fn send_padding(mut peer: tokio::io::DuplexStream) -> tokio::io::DuplexStream {
    peer.write_all(&compute_password_hash("secret123"))
        .await
        .unwrap();
    peer.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
    peer.write_all(&vec![0; u16::MAX as usize]).await.unwrap();
    peer
}
