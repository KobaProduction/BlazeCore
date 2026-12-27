use super::*;
use crate::tcp::ingress::tests::FakeTcpCase;
use tokio::io::AsyncReadExt;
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
            fake_case(case).await;
        }
    })
    .await
    .unwrap();
}
async fn fake_case(case: FakeTcpCase) {
    let mut tasks = JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let split = payload.len().min(5);
    let prefix = payload[..split].to_vec();
    let (server, mut peer) = tokio::io::duplex(8192);
    tasks.spawn(async move {
        let ingress = IngressCapability::from(selector).bind(resolver);
        let result = relay_tcp_stream(Box::new(server), target, prefix, ingress).await;
        assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
    });
    peer.write_all(&payload[split..]).await.unwrap();
    peer.shutdown().await.unwrap();
    check_reply(case, peer).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn check_reply(case: FakeTcpCase, mut peer: tokio::io::DuplexStream) {
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    if case == FakeTcpCase::Unknown {
        assert!(reply.is_empty());
    } else {
        case.assert_reply(&reply);
    }
}
#[tokio::test]
async fn outbound_timeout_keeps_the_dial_error_wording() {
    use crate::tcp::ingress::tests::{TARGET, failure_selector};

    let target = NetLocation::from_str(TARGET, None).unwrap();
    let (server, peer) = tokio::io::duplex(256);
    let error = relay_tcp_stream(
        Box::new(server),
        target,
        Vec::new(),
        IngressCapability::from(failure_selector(false, Some(std::io::ErrorKind::TimedOut)))
            .bind(Arc::new(crate::resolver::NativeResolver::new())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_dial_error(error);
    assert_empty(peer).await;
}
fn assert_dial_error(error: io::Error) {
    assert!(
        error
            .to_string()
            .starts_with("failed to setup client stream to ")
    );
}
async fn assert_empty(mut peer: tokio::io::DuplexStream) {
    let mut response = Vec::new();
    peer.read_to_end(&mut response).await.unwrap();
    assert!(response.is_empty());
}

#[tokio::test]
async fn sniff_replays_header_tail_without_an_ack_frame() {
    timeout(Duration::from_secs(5), sniff()).await.unwrap();
}
async fn sniff() {
    let mut tasks = JoinSet::new();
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
    check_replay(peer, &hello[5..]).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn check_replay(mut peer: tokio::io::DuplexStream, tail: &[u8]) {
    peer.write_all(tail).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut response = Vec::new();
    peer.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"greetinglater");
}
