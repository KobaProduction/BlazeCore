use super::*;
pub(super) async fn cancellation() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for (during_dial, payload) in [
        (false, Vec::new()),
        (
            true,
            crate::sniff::tests::hello(&rustls::version::TLS13, true),
        ),
        (false, b"GET / HTTP/1.1\r\nHost: sniff.example\r\n".to_vec()),
        (true, crate::sniff::tests::http_request()),
    ] {
        tokio::time::timeout(Duration::from_secs(3), async {
            cancel(&resources, during_dial, payload).await;
        })
        .await
        .unwrap();
    }
}
async fn cancel(resources: &Arc<ResourceScope>, during_dial: bool, payload: Vec<u8>) {
    let resolver = pending_resolver();
    let selector = sniff_selector(resources, &resolver);
    let (client, transport) = tokio::io::duplex(8192);
    let (done, finished) = tokio::sync::oneshot::channel();
    let mut drivers = JoinSet::new();
    drivers.spawn(accept(transport, selector, resolver.clone(), done));
    let mut session = H2ClientSession::new(Box::new(client)).await.unwrap();
    let stream = send(&mut session, &payload).await;
    reset(stream, finished, &resolver, during_dial).await;
    assert!(session.is_ready());
    drivers.shutdown().await;
}
fn sniff_selector(
    resources: &Arc<ResourceScope>,
    resolver: &Arc<PendingResolver>,
) -> Arc<ClientProxySelector> {
    let rule = crate::config::test_support::from_json_str(
        r#"{
  "masks": "sniff.example",
  "action": "allow",
  "override_address": "pending.test:443"
}"#,
    )
    .unwrap();
    Arc::new(
        create_test_selector(vec![rule], resolver.clone(), resources)
            .unwrap()
            .with_sniff(true),
    )
}
async fn accept(
    transport: tokio::io::DuplexStream,
    selector: Arc<ClientProxySelector>,
    resolver_clone: Arc<PendingResolver>,
    done: tokio::sync::oneshot::Sender<()>,
) {
    let mut connection = h2::server::handshake(transport).await.unwrap();
    let (request, respond) = connection.accept().await.unwrap().unwrap();
    let mut tunnels = JoinSet::new();
    tunnels.spawn(async move {
        tunnel(
            request,
            respond,
            NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap(),
            IngressCapability::from(selector).bind(resolver_clone),
        )
        .await
        .unwrap();
        done.send(()).unwrap();
    });
    while connection.accept().await.is_some() {}
}
async fn send(session: &mut H2ClientSession, payload: &[u8]) -> H2MultiStream {
    let (response, mut stream) = session
        .open(connect(crate::tcp::ingress::tests::TARGET))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    stream.write_all(payload).await.unwrap();
    stream
}
async fn reset(
    stream: H2MultiStream,
    mut finished: tokio::sync::oneshot::Receiver<()>,
    resolver: &PendingResolver,
    during_dial: bool,
) {
    wait_for_reset_point(resolver, during_dial).await;
    assert!(matches!(
        finished.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    let reset_at = tokio::time::Instant::now();
    drop(stream);
    tokio::time::timeout(crate::sniff::SNIFF_TIMEOUT, finished)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tokio::time::Instant::now(), reset_at);
    if during_dial {
        resolver.dropped.notified().await;
    }
}
pub(super) async fn concurrent() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let mut upstreams = JoinSet::new();
        let rules = upstream_rules(&mut upstreams).await;
        let selector = create_test_selector(rules, resolver.clone(), &resources).unwrap();
        let selector = Arc::new(selector.with_sniff(true));
        let (mut session, _server) = start(selector, resolver, resources).await;
        exchange_both(&mut session).await;
        while let Some(result) = upstreams.join_next().await {
            result.unwrap();
        }
        assert!(session.is_ready());
    })
    .await
    .unwrap();
}
async fn upstream_rules(upstreams: &mut JoinSet<()>) -> Vec<crate::config::ResolvedRuleConfig> {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut rules = Vec::new();
    for name in ["a.invalid", "b.invalid"] {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        rules.push(
            crate::config::test_support::from_json_str(&format!(
                r#"{{
  "masks": "{name}",
  "action": "allow",
  "override_address": "127.0.0.1:{}"
}}"#,
                listener.local_addr().unwrap().port(),
            ))
            .unwrap(),
        );
        upstreams.spawn(serve_host(listener, name, barrier.clone()));
    }
    rules
}
async fn serve_host(
    listener: tokio::net::TcpListener,
    name: &str,
    barrier: Arc<tokio::sync::Barrier>,
) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let expected = format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n");
    let mut bytes = vec![0; expected.len()];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected.as_bytes());
    barrier.wait().await;
    stream.write_all(name.as_bytes()).await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    stream.shutdown().await.unwrap();
}
async fn start(
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
) -> (
    H2ClientSession,
    tokio_util::task::AbortOnDropHandle<io::Result<()>>,
) {
    let (client, transport) = tokio::io::duplex(8192);
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve_fixture(
        Box::new(transport),
        None,
        selector,
        resolver,
        resources,
    )));
    let session = H2ClientSession::new(Box::new(client)).await.unwrap();
    (session, server)
}
async fn exchange_both(session: &mut H2ClientSession) {
    let mut second_session = session.clone();
    let (first, second) = tokio::join!(
        session.open(connect(crate::tcp::ingress::tests::TARGET)),
        second_session.open(connect(crate::tcp::ingress::tests::TARGET)),
    );
    let (response, mut first) = first.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    let (response, mut second) = second.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    tokio::join!(
        exchange(&mut first, "a.invalid"),
        exchange(&mut second, "b.invalid")
    );
}
async fn exchange(stream: &mut H2MultiStream, name: &str) {
    stream
        .write_all(format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reply = vec![0; name.len()];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, name.as_bytes());
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
}

async fn wait_for_reset_point(resolver: &PendingResolver, during_dial: bool) {
    if during_dial {
        resolver.started.notified().await;
    } else {
        // Paused time advances after the H2 drivers deliver queued DATA to the probe.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}
