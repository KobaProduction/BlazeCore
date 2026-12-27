use super::*;
use crate::tcp::ingress::tests::FakeTcpCase;
pub(super) async fn fake() {
    timeout(Duration::from_secs(10), async {
        for case in [
            FakeTcpCase::Dns,
            FakeTcpCase::Tls,
            FakeTcpCase::Http,
            FakeTcpCase::Plain,
            FakeTcpCase::Unknown,
        ] {
            exercise(case).await;
        }
    })
    .await
    .unwrap();
}
async fn pair(resources: &Arc<ResourceScope>) -> (H2MuxClientSession, H2MuxServerSession) {
    let (client, server) = tokio::io::duplex(65536);
    let options = H2MuxOptions::default();
    let (client, server) = tokio::join!(
        H2MuxClientSession::new(client, &options),
        H2MuxServerSession::new(server, resources)
    );
    (client.unwrap(), server.unwrap())
}
fn tcp_payload(case: FakeTcpCase, payload: &[u8]) -> &[u8] {
    if case == FakeTcpCase::Unknown {
        b"x"
    } else {
        payload
    }
}
async fn exercise(case: FakeTcpCase) {
    let mut tasks = JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let (mut client, mut server) = pair(&resources).await;
    let mut stream = client.open_tcp(&target).await.unwrap();
    let data = tcp_payload(case, &payload);
    stream.write_all(data).await.unwrap();
    stream.shutdown().await.unwrap();
    let inbound = server.accept().await.unwrap();
    tasks.spawn(async move {
        let result = handle_h2mux_tcp(inbound.stream, target, selector, resolver).await;
        assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
    });
    check_reply(stream, case).await;
    finish(tasks).await;
}
async fn check_reply(mut stream: impl AsyncRead + Unpin, case: FakeTcpCase) {
    let mut reply = Vec::new();
    let result = stream.read_to_end(&mut reply).await;
    if case == FakeTcpCase::Unknown {
        assert!(reply.is_empty());
    } else {
        result.unwrap();
        case.assert_reply(&reply);
    }
}
async fn finish(mut tasks: JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
pub(super) async fn sniff() {
    timeout(Duration::from_secs(5), sniff_stream())
        .await
        .unwrap();
}
async fn sniff_stream() {
    let mut tasks = JoinSet::new();
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver) =
        crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
    let (mut client, mut server) = pair(&resources).await;
    let location = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
    let mut stream = client.open_tcp(&location).await.unwrap();
    stream.write_all(&hello).await.unwrap();
    stream.shutdown().await.unwrap();
    let inbound = server.accept().await.unwrap();
    tasks.spawn(connect(inbound.stream, location, selector, resolver));
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"greetinglater");
    finish(tasks).await;
}
async fn connect(
    stream: H2MuxServerStream,
    location: NetLocation,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) {
    handle_h2mux_tcp(stream, location, selector, resolver)
        .await
        .unwrap();
}
