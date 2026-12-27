use super::*;
use crate::hysteria2_server::udp::parse_udp_packet;
use crate::tcp::ingress::tests::FakeTcpCase;
use tokio::io::AsyncReadExt;
use tokio::io::DuplexStream;
#[tokio::test]
async fn fake_dns_adapter_contract() {
    timeout(Duration::from_secs(10), async {
        for case in [
            FakeTcpCase::Dns,
            FakeTcpCase::Tls,
            FakeTcpCase::Http,
            FakeTcpCase::Plain,
            FakeTcpCase::Unknown,
        ] {
            check_fake(case).await;
        }
    })
    .await
    .unwrap();
}
async fn check_fake(case: FakeTcpCase) {
    let mut tasks = tokio::task::JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let split = payload.len().min(5);
    let prefix = payload[..split].to_vec();
    let (server, peer) = tokio::io::duplex(8192);
    tasks.spawn(async move {
        let ingress = IngressCapability::from(selector).bind(resolver);
        let result = relay_tcp_stream(Box::new(server), target, prefix, ingress).await;
        assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
    });
    check_reply(peer, &payload[split..], case).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn check_reply(mut peer: DuplexStream, payload: &[u8], case: FakeTcpCase) {
    read_status(&mut peer, case).await;
    if case != FakeTcpCase::Unknown {
        peer.write_all(payload).await.unwrap();
        peer.shutdown().await.unwrap();
    }
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    if case == FakeTcpCase::Unknown {
        assert!(reply.is_empty());
    } else {
        case.assert_reply(&reply);
    }
}
#[tokio::test]
async fn sniff_reply_gates_payload_and_is_not_repeated() {
    timeout(Duration::from_secs(5), sniff()).await.unwrap();
}
async fn sniff() {
    let mut tasks = tokio::task::JoinSet::new();
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver) =
        crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
    let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
    let (server, peer) = tokio::io::duplex(8192);
    let prefix = hello[..5].to_vec();
    tasks.spawn(async move {
        let ingress = IngressCapability::from(selector).bind(resolver);
        relay_tcp_stream(Box::new(server), target, prefix, ingress)
            .await
            .unwrap();
    });
    check_greeting(peer, &hello[5..]).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn check_greeting(mut peer: DuplexStream, remaining: &[u8]) {
    assert_eq!(peer.read_u8().await.unwrap(), 0);
    assert_eq!(peer.read_u8().await.unwrap(), 0);
    let padding = peer.read_u8().await.unwrap() as usize;
    peer.read_exact(&mut vec![0; padding]).await.unwrap();
    peer.write_all(remaining).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut response = Vec::new();
    peer.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"greetinglater");
}
#[tokio::test(start_paused = true)]
async fn partial_optimistic_status_never_attempts_a_failure_frame() {
    use crate::tcp::ingress::tests::{TARGET, failure_selector};

    let target = NetLocation::from_str(TARGET, None).unwrap();
    let (server, mut peer) = tokio::io::duplex(1);
    let started = tokio::time::Instant::now();
    let ingress = IngressCapability::from(failure_selector(
        true,
        Some(io::ErrorKind::ConnectionRefused),
    ))
    .bind(Arc::new(crate::resolver::NativeResolver::new()));
    let error = relay_tcp_stream(Box::new(server), target, Vec::new(), ingress)
        .await
        .unwrap_err();
    assert_eq!(started.elapsed(), crate::util::STREAM_SETUP_TIMEOUT);
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

    let mut response = Vec::new();
    peer.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, [0]);
}

#[tokio::test]
async fn optimistic_success_is_not_followed_by_a_failure_status() {
    for failure in [Ok(None), Err(std::io::ErrorKind::ConnectionRefused.into())] {
        let (server, mut peer) = tokio::io::duplex(512);
        let mut server: Box<dyn AsyncStream> = Box::new(server);
        server.write_all(&tcp_response(true, "")).await.unwrap();
        let _ = finish_tcp_setup(&mut server, failure, true).await;
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(&response[..2], &[0, 0]);
        assert_eq!(response.len(), 3 + response[2] as usize);
    }
}

#[tokio::test]
async fn success_follows_dial_and_precedes_target_bytes() {
    let (server, mut peer) = tokio::io::duplex(512);
    let (target, _target_peer) = tokio::io::duplex(512);
    let (ready, dial) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(delayed_dial(server, target, dial));
    assert!(
        timeout(Duration::from_millis(10), peer.read_u8())
            .await
            .is_err()
    );
    ready.send(()).unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    task.await.unwrap();
    assert_eq!(&wire[..2], &[0, 0]);
    assert_eq!(&wire[3 + wire[2] as usize..], b"greetinglater");
}
async fn delayed_dial(
    server: DuplexStream,
    target: DuplexStream,
    dial: tokio::sync::oneshot::Receiver<()>,
) {
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let _target = complete_tcp_setup(&mut server, async {
        dial.await.unwrap();
        Ok(Some(TcpClientSetupResult {
            client_stream: Box::new(target),
            early_data: Some(b"greeting".to_vec()),
        }))
    })
    .await
    .unwrap();
    server.write_all(b"later").await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn failed_dials_report_failure_without_exposing_internal_errors() {
    for (kind, blocked) in [
        (std::io::ErrorKind::PermissionDenied, true),
        (std::io::ErrorKind::PermissionDenied, false),
        (std::io::ErrorKind::ConnectionRefused, false),
        (std::io::ErrorKind::TimedOut, false),
    ] {
        check_failed_dial(kind, blocked).await;
    }
}
async fn check_failed_dial(kind: io::ErrorKind, blocked: bool) {
    let (server, peer) = tokio::io::duplex(512);
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let result = complete_tcp_setup(&mut server, async {
        if blocked {
            Ok(None)
        } else if kind == std::io::ErrorKind::TimedOut {
            std::future::pending().await
        } else {
            Err(std::io::Error::new(kind, "private target details"))
        }
    })
    .await;
    if blocked {
        assert!(result.unwrap().is_none());
    } else {
        assert_eq!(result.err().unwrap().kind(), kind);
    }
    assert_failure(peer).await;
}
async fn assert_failure(mut peer: DuplexStream) {
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire[0], 1);
    let message_len = wire[1] as usize;
    assert!(message_len > 0);
    assert!(!String::from_utf8_lossy(&wire).contains("private target details"));
    assert_eq!(wire.len(), 3 + message_len + wire[2 + message_len] as usize);
}
#[tokio::test(start_paused = true)]
async fn stalled_success_response_has_a_deadline() {
    let (server, _peer) = tokio::io::duplex(1);
    let (target, _target_peer) = tokio::io::duplex(1);
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let result = complete_tcp_setup(&mut server, async {
        Ok(Some(TcpClientSetupResult {
            client_stream: Box::new(target),
            early_data: None,
        }))
    })
    .await;
    assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn ipv6_request_preserves_coalesced_payload() {
    let location = NetLocation::new(Address::Ipv6(std::net::Ipv6Addr::LOCALHOST), 443);
    let address = wire_address(&location);
    assert_eq!(address, "[::1]:443");
    let mut request = encode_varint(FRAME_TYPE_TCP_REQUEST).unwrap().to_vec();
    request.extend_from_slice(&encode_varint(address.len() as u64).unwrap());
    request.extend_from_slice(address.as_bytes());
    request.extend_from_slice(&[0]);
    request.extend_from_slice(b"request payload");
    let (parsed, reader) = handle_tcp_header(&mut request.as_slice()).await.unwrap();
    assert_eq!(parsed, location);
    assert_eq!(reader.unparsed_data(), b"request payload");
    let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 1, address.len() as u8];
    packet.extend_from_slice(address.as_bytes());
    packet.extend_from_slice(b"udp");
    assert_eq!(parse_udp_packet(&packet).unwrap().location, location);
}

async fn read_status(peer: &mut DuplexStream, case: FakeTcpCase) {
    assert_eq!(
        peer.read_u8().await.unwrap(),
        u8::from(case == FakeTcpCase::Unknown)
    );
    let message = peer.read_u8().await.unwrap() as usize;
    peer.read_exact(&mut vec![0; message]).await.unwrap();
    let padding = peer.read_u8().await.unwrap() as usize;
    peer.read_exact(&mut vec![0; padding]).await.unwrap();
}
