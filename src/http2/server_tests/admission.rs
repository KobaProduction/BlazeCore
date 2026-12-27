use super::*;
pub(super) async fn permits() {
    const CHILD: &str = "BLAZECORE_HTTP2_ADMISSION_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "http2::server::tests::admission_permits_are_released_on_reset_and_owner_drop",
            CHILD,
            "1",
        );
        return;
    }
    let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        max_streams: Some(1),
        max_streams_per_connection: Some(2),
        ..Default::default()
    });
    exercise(resources).await;
}
async fn exercise(resources: Arc<ResourceScope>) {
    let resolver = pending_resolver();
    let mut peer = peer_with_scope(PeerMode::Http, resolver.clone(), &resources).await;
    let mut other = peer.session.clone();
    saturate(&mut peer, &mut other, &resolver, &resources).await;
    wait_release(&resources).await;
    {
        let next = other.open(connect("pending.test:443"));
        tokio::pin!(next);
        tokio::select! {
            _ = resolver.started.notified() => {},
            _ = &mut next => panic!("permit was not returned"),
        }
        peer.server.abort();
    }
    wait_release(&resources).await;
}
async fn saturate(
    peer: &mut Peer,
    other: &mut H2ClientSession,
    resolver: &PendingResolver,
    resources: &ResourceScope,
) {
    let first = peer.session.open(connect("pending.test:443"));
    tokio::pin!(first);
    tokio::select! {
        _ = resolver.started.notified() => {},
        _ = &mut first => panic!("unexpected completion"),
    }
    assert_eq!(resources.snapshot().streams.active, 1);
    assert!(other.open(connect("pending.test:443")).await.is_err());
    assert_eq!(resources.snapshot().streams.active, 1);
}
async fn wait_release(resources: &ResourceScope) {
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while resources.snapshot().streams.active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

pub(super) async fn failure() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    drop(listener);
    let mut peer = mixed().await;
    let request = Request::builder()
        .uri("https://example.com/")
        .body(())
        .unwrap();
    let (response, _) = peer.session.open(request).await.unwrap();
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers[header::ALLOW], "CONNECT");
    let (response, _) = peer.session.open(connect(&target)).await.unwrap();
    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
}

pub(super) async fn concurrent() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(echo(listener));
        let mut peer = mixed().await;
        run_concurrent(&mut peer, &target).await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}
async fn mixed() -> Peer {
    peer(PeerMode::Mixed, Arc::new(NativeResolver::new())).await
}
async fn echo(listener: tokio::net::TcpListener) {
    let mut tasks = JoinSet::new();
    for _ in 0..3 {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            stream.write_all(b"banner").await.unwrap();
            let mut data = Vec::new();
            if stream.read_to_end(&mut data).await.is_ok() {
                let _ = stream.write_all(&data).await;
                let _ = stream.shutdown().await;
            }
        });
    }
    while tasks.join_next().await.is_some() {}
}
async fn run_concurrent(peer: &mut Peer, target: &str) {
    let (_, abandoned) = peer.session.open(connect(target)).await.unwrap();
    drop(abandoned);
    let mut session = peer.session.clone();
    let (a, b) = tokio::join!(
        peer.session.open(connect(target)),
        session.open(connect(target))
    );
    let (a, mut first) = a.unwrap();
    let (b, mut second) = b.unwrap();
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(b.status, StatusCode::OK);
    tokio::join!(
        exchange(&mut first, b"first"),
        exchange(&mut second, b"second")
    );
}
async fn exchange(stream: &mut H2MultiStream, data: &[u8]) {
    let mut banner = [0; 6];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"banner");
    stream.write_all(data).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, data);
}
