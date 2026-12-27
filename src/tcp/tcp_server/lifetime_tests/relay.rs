use super::*;
use crate::control::catalog::RuleDescription;
use crate::control::flows::{FlowContext, FlowRegistry};
use tokio::io::{AsyncReadExt, DuplexStream};

#[derive(Debug)]
struct Handler(Arc<ClientProxySelector>);
#[async_trait]
impl TcpServerHandler for Handler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::TcpForward {
            remote_location: NetLocation::from_str("127.0.0.1:80", None)?,
            stream,
            need_initial_flush: true,
            ingress: (self.0.clone()).into(),
            connection_success_response: Some(b"response".to_vec().into_boxed_slice()),
            connection_failure_response: None,
            initial_remote_data: Some(b"request".to_vec().into_boxed_slice()),
        })
    }
}
#[derive(Debug)]
struct ReadyConnector(std::sync::Mutex<Option<FlushStream>>);

#[async_trait]
impl SocketConnector for ReadyConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        Ok(Box::new(self.0.lock().unwrap().take().unwrap()))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_flow_drops_a_blocked_initial_response() {
    let resources = resources();
    let registry = Arc::new(FlowRegistry::default());
    let (inbound, _peer) = tokio::io::duplex(1);
    let (outbound, _target) = tokio::io::duplex(64);
    let selector = tracked(outbound, &registry);
    let relay = tokio::spawn(process_test_stream(
        resources.clone(),
        inbound,
        Arc::new(Handler(selector)),
        Arc::new(PendingResolver),
    ));
    cancel_active(&registry).await;
    let error = timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(registry.snapshot(0).connections.is_empty());
}
async fn cancel_active(registry: &Arc<FlowRegistry>) {
    timeout(Duration::from_secs(1), async {
        while registry.snapshot(0).connections.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    registry.cancel_all();
}
fn ready(outbound: DuplexStream) -> ClientProxyChain {
    let stream = FlushStream {
        inner: outbound,
        stalled: false,
        flushes: Arc::default(),
    };
    chain(stream)
}
fn chain(outbound: FlushStream) -> ClientProxyChain {
    ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(ReadyConnector(
            std::sync::Mutex::new(Some(outbound)),
        )))],
        vec![],
    )
}
fn tracked(outbound: DuplexStream, registry: &Arc<FlowRegistry>) -> Arc<ClientProxySelector> {
    let chain = ready(outbound);
    let group =
        ClientChainGroup::new(vec![chain]).with_description(Some(Arc::new(RuleDescription {
            payload: "all".into(),
            proxy: "DIRECT".into(),
            context: Some(Arc::new(FlowContext {
                registry: registry.clone(),
                generation: 1,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "Socks5".into(),
            })),
        })));
    select(group)
}
fn select(group: ClientChainGroup) -> Arc<ClientProxySelector> {
    Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![crate::address::NetLocationMask::ANY],
        ConnectAction::new_allow(None, group),
    )]))
}
#[tokio::test]
async fn fixed_tcp_releases_setup_owners_before_relay_and_half_close() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        let (inbound, mut peer) = tokio::io::duplex(64);
        let (outbound, mut target) = tokio::io::duplex(64);
        let (relay, owners) = relay(inbound, outbound, resources);
        check_initial(&mut peer, &mut target).await;
        owners();
        assert!(!relay.is_finished());
        half_close(peer, target).await;
        relay.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
fn relay(
    inbound: DuplexStream,
    outbound: DuplexStream,
    resources: Arc<ResourceScope>,
) -> (tokio::task::JoinHandle<io::Result<()>>, impl FnOnce()) {
    let selector = select(ClientChainGroup::new(vec![ready(outbound)]));
    let resolver: Arc<dyn Resolver> = Arc::new(PendingResolver);
    let handler = Arc::new(Handler(selector.clone()));
    let weak_selector = Arc::downgrade(&selector);
    let weak_resolver = Arc::downgrade(&resolver);
    let weak_handler = Arc::downgrade(&handler);
    drop(selector);
    let relay = tokio::spawn(process_test_stream(resources, inbound, handler, resolver));
    let check = move || {
        assert!(weak_selector.upgrade().is_none());
        assert!(weak_resolver.upgrade().is_none());
        assert!(weak_handler.upgrade().is_none());
    };
    (relay, check)
}
async fn check_initial(peer: &mut DuplexStream, target: &mut DuplexStream) {
    let mut response = [0; 8];
    peer.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"response");
    let mut request = [0; 7];
    target.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"request");
}
async fn half_close(mut peer: DuplexStream, mut target: DuplexStream) {
    peer.write_all(b"live request").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    target.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"live request");
    target.write_all(b"reply after FIN").await.unwrap();
    target.shutdown().await.unwrap();
    bytes.clear();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"reply after FIN");
}
#[tokio::test(start_paused = true)]
async fn initial_writes_and_flushes_have_deadlines() {
    let resources = resources();
    for (inbound, outbound, response, request) in [
        (1, 64, false, false),
        (64, 1, false, false),
        (64, 64, true, false),
        (64, 64, false, true),
    ] {
        check_deadline(resources.clone(), (inbound, response), (outbound, request)).await;
    }
}
fn flush_pair((capacity, stalled): (usize, bool)) -> (FlushStream, DuplexStream, Arc<AtomicUsize>) {
    let (inner, peer) = tokio::io::duplex(capacity);
    let flushes = Arc::new(AtomicUsize::new(0));
    let stream = FlushStream {
        inner,
        stalled,
        flushes: flushes.clone(),
    };
    (stream, peer, flushes)
}
async fn check_deadline(
    resources: Arc<ResourceScope>,
    response: (usize, bool),
    request: (usize, bool),
) {
    let (inbound, mut peer, response_flushes) = flush_pair(response);
    let (outbound, mut target, request_flushes) = flush_pair(request);
    let selector = select(ClientChainGroup::new(vec![chain(outbound)]));
    assert_timeout(resources, inbound, selector).await;
    if response.1 {
        assert!(response_flushes.load(Ordering::Relaxed) > 0);
    }
    if request.1 {
        assert!(request_flushes.load(Ordering::Relaxed) > 0);
    }
    peer.read_to_end(&mut Vec::new()).await.unwrap();
    target.read_to_end(&mut Vec::new()).await.unwrap();
}
async fn assert_timeout(
    resources: Arc<ResourceScope>,
    inbound: FlushStream,
    selector: Arc<ClientProxySelector>,
) {
    let started = tokio::time::Instant::now();
    let error = timeout(
        Duration::from_secs(61),
        process_test_stream(
            resources.clone(),
            inbound,
            Arc::new(Handler(selector)),
            Arc::new(PendingResolver),
        ),
    )
    .await
    .expect("initial writes retained the stream indefinitely")
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(started.elapsed(), Duration::from_secs(60));
}
#[tokio::test]
async fn protocol_response_precedes_chained_greeting() {
    let resources = resources();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let handler = chained(listener.local_addr().unwrap(), resolver.clone(), &resources);
    let (server, peer) = tokio::io::duplex(512);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(greet(listener));
    let stream_resources = resources.clone();
    tasks.spawn(async move {
        process_test_stream(stream_resources, server, handler, resolver)
            .await
            .unwrap();
    });
    assert_greeting(peer).await;
    while let Some(result) = timeout(Duration::from_secs(3), tasks.join_next())
        .await
        .unwrap()
    {
        result.unwrap();
    }
}
async fn assert_greeting(mut peer: DuplexStream) {
    let mut response = [0; 21];
    timeout(Duration::from_secs(3), peer.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"responsegreetinglater");
}
async fn greet(listener: tokio::net::TcpListener) {
    let (mut socket, _) = listener.accept().await.unwrap();
    socket.read_exact(&mut [0; 3]).await.unwrap();
    socket.write_all(&[5, 0]).await.unwrap();
    socket.read_exact(&mut [0; 10]).await.unwrap();
    socket
        .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00greeting")
        .await
        .unwrap();
    let mut request = [0; 7];
    socket.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"request");
    socket.write_all(b"later").await.unwrap();
}
fn chained(
    address: SocketAddr,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<Handler> {
    let rule=crate::config::test_support::from_json(serde_json::json!({"masks":"0.0.0.0/0","client_proxy":{"address":address,"protocol":{"type":"socks"}}})).unwrap();

    Arc::new(Handler(Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![rule],
            resolver.clone(),
            resources,
        )
        .unwrap(),
    )))
}
