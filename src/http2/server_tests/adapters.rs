use super::*;
use crate::tcp::ingress::tests::FakeTcpCase;
pub(super) async fn dns() {
    tokio::time::timeout(Duration::from_secs(10), async {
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
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut tasks = JoinSet::new();
    let (selector, resolver, target, payload) = case.fixture(&mut tasks, &resources).await;
    let (mut session, server) = start(selector, resolver, resources.clone()).await;
    let _server = tokio_util::task::AbortOnDropHandle::new(server);
    let (response, mut stream) = session.open(connect(&target.to_string())).await.unwrap();
    if case == FakeTcpCase::Unknown {
        assert_eq!(response.status, StatusCode::BAD_GATEWAY);
        check_dns(&mut session, &mut tasks, &resources).await;
    } else {
        assert_eq!(response.status, StatusCode::OK);
        exchange(&mut stream, &payload, case).await;
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
async fn check_dns(
    session: &mut H2ClientSession,
    tasks: &mut JoinSet<()>,
    resources: &Arc<ResourceScope>,
) {
    let payload = FakeTcpCase::Dns.fixture(tasks, resources).await.3;
    let (response, mut next) = session.open(connect("198.18.0.1:53")).await.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    exchange(&mut next, &payload, FakeTcpCase::Dns).await;
}
async fn exchange(stream: &mut H2MultiStream, payload: &[u8], case: FakeTcpCase) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    case.assert_reply(&reply);
}
pub(super) async fn sniff() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let mut tasks = JoinSet::new();
        let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let (selector, resolver) =
            crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
        let (mut session, server) = start(selector, resolver, resources).await;
        assert_replay(&mut session, &hello).await;
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}
async fn start(
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
) -> (H2ClientSession, tokio::task::JoinHandle<io::Result<()>>) {
    let (client, transport) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_fixture(
        Box::new(transport),
        None,
        selector,
        resolver,
        resources,
    ));
    let session = H2ClientSession::new(Box::new(client)).await.unwrap();
    (session, server)
}
async fn assert_replay(session: &mut H2ClientSession, hello: &[u8]) {
    let (response, mut stream) = session
        .open(connect(crate::tcp::ingress::tests::TARGET))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    stream.write_all(hello).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"greetinglater");
}
