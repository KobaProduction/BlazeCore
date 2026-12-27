use super::*;
use crate::tcp::ingress::tests::{TARGET, failure_selector, socks_target};
use tokio::io::{AsyncReadExt, DuplexStream};

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
#[derive(Debug)]
struct FlushOnlyHandler(Arc<ClientProxySelector>);

#[async_trait]
impl TcpServerHandler for FlushOnlyHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::TcpForward {
            remote_location: NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None)?,
            stream,
            need_initial_flush: true,
            ingress: (self.0.clone()).into(),
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: None,
        })
    }
}

#[tokio::test]
async fn sniff_flushes_buffered_inbound_without_an_explicit_reply() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let (selector, resolver) =
            crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
        let (server, peer, flushes) = flush_stream(8192);
        let handler = Arc::new(FlushOnlyHandler(selector));
        serve(&mut tasks, resources, server, handler, resolver);
        while flushes.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        greeting(peer, hello, tasks).await;
    })
    .await
    .unwrap();
}

type Tasks = tokio::task::JoinSet<()>;
fn serve(
    streams: &mut Tasks,
    resources: Arc<ResourceScope>,
    server: impl AsyncStream + 'static,
    handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
) {
    streams.spawn(async move {
        process_test_stream(resources, server, handler, resolver)
            .await
            .unwrap()
    });
}
async fn greeting(mut peer: DuplexStream, hello: Vec<u8>, mut tasks: Tasks) {
    peer.write_all(&hello).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"greetinglater");
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
#[tokio::test]
async fn reply_gated_socks_and_connect_sniff_route_and_preserve_proxy_ip() {
    let resources = resources();
    for socks in [true, false] {
        timeout(Duration::from_secs(5), async {
            let mut tasks = tokio::task::JoinSet::new();
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let (selector, resolver) = socks_target(hello.clone(), &mut tasks, &resources).await;
            let handler = proxy(socks, selector, resolver.clone(), &resources);
            let (server, mut peer) = tokio::io::duplex(8192);
            serve(&mut tasks, resources.clone(), server, handler, resolver);
            handshake(&mut peer, socks).await;
            greeting(peer, hello, tasks).await;
        })
        .await
        .unwrap();
    }
}

fn proxy(
    socks: bool,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<dyn TcpServerHandler> {
    if socks {
        Arc::new(crate::socks_handler::SocksTcpServerHandler::new(
            None, None, selector, resolver, resources,
        ))
    } else {
        Arc::new(crate::http_handler::HttpTcpServerHandler::new(
            None, selector, resolver, resources,
        ))
    }
}
async fn handshake(peer: &mut DuplexStream, socks: bool) {
    if socks {
        handshake_socks(peer).await;
    } else {
        handshake_connect(peer).await;
    }
}
async fn handshake_socks(peer: &mut DuplexStream) {
    peer.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    peer.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    peer.write_all(&[5, 1, 0, 1, 203, 0, 113, 1, 1, 187])
        .await
        .unwrap();
    let mut reply = [0; 10];
    peer.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
}
async fn handshake_connect(peer: &mut DuplexStream) {
    peer.write_all(format!("CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    http_success(peer).await;
}
async fn http_success(peer: &mut DuplexStream) {
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n\r\n") {
        reply.push(peer.read_u8().await.unwrap());
    }
    assert!(reply.starts_with(b"HTTP/1.1 200"));
}
#[tokio::test]
async fn coalesced_connect_dns_pipeline_drains_replies_during_prefix_replay() {
    let resources = resources();
    timeout(Duration::from_secs(5), async {
        let resolver: Arc<dyn Resolver> = Arc::new(PendingResolver);
        let handler = dns_handler(resolver.clone(), &resources);
        let (server, mut peer) = tokio::io::duplex(65536);
        let prefix = dns_prefix();
        peer.write_all(&prefix).await.unwrap();
        peer.shutdown().await.unwrap();
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(process_test_stream(
            resources.clone(),
            server,
            handler,
            resolver,
        )));
        http_success(&mut peer).await;
        check_answers(&mut peer).await;
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

fn dns_handler(
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<dyn TcpServerHandler> {
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let selector = Arc::new(
        ClientProxySelector::new(vec![])
            .with_fake_dns_context(Some(context))
            .unwrap(),
    );
    Arc::new(crate::http_handler::HttpTcpServerHandler::new(
        None,
        selector,
        resolver.clone(),
        resources,
    ))
}
fn dns_prefix() -> Vec<u8> {
    let mut prefix = b"CONNECT 192.0.2.1:53 HTTP/1.1\r\nHost: 192.0.2.1:53\r\n\r\n".to_vec();
    for id in 0..1200 {
        let mut query = Message::query();
        query.metadata.id = id;
        query.add_query(Query::query(
            Name::from_ascii("a.test").unwrap(),
            RecordType::A,
        ));
        let bytes = query.to_vec().unwrap();
        prefix.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        prefix.extend_from_slice(&bytes);
    }
    assert!(prefix.len() > 30 * 1024 && prefix.len() < 32 * 1024);
    prefix
}
async fn check_answers(peer: &mut DuplexStream) {
    for id in 0..1200 {
        let length = peer.read_u16().await.unwrap() as usize;
        let mut bytes = vec![0; length];
        peer.read_exact(&mut bytes).await.unwrap();
        let answer = Message::from_vec(&bytes).unwrap();
        assert_eq!(answer.metadata.id, id);
        assert_eq!(answer.answers.len(), 1);
    }
}
#[derive(Debug)]
struct DelayedConnector(std::sync::Mutex<Option<tokio::io::DuplexStream>>);
#[async_trait]
impl SocketConnector for DelayedConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        tokio::time::sleep(Duration::from_millis(900)).await;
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
fn delayed(outbound: DuplexStream) -> Arc<ClientProxySelector> {
    Arc::new(
        ClientProxySelector::new(vec![ConnectRule::new(
            vec![
                crate::address::NetLocationMask::from("sniff.example").unwrap(),
                crate::address::NetLocationMask::ANY,
            ],
            ConnectAction::new_allow(
                None,
                ClientChainGroup::new(vec![ClientProxyChain::new(
                    vec![InitialHopEntry::Direct(Arc::new(DelayedConnector(
                        std::sync::Mutex::new(Some(outbound)),
                    )))],
                    vec![],
                )]),
            ),
        )])
        .with_sniff(true),
    )
}
#[tokio::test(start_paused = true)]
async fn sniff_wait_does_not_consume_outbound_connect_budget() {
    let resources = resources();
    let (outbound, mut target) = tokio::io::duplex(64);
    target.write_all(b"ready").await.unwrap();
    target.shutdown().await.unwrap();
    let selector = delayed(outbound);
    let (server, mut peer) = tokio::io::duplex(64);
    let started = tokio::time::Instant::now();
    let task = start_delayed(resources, server, selector);
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"ready");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    peer.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

fn start_delayed(
    resources: Arc<ResourceScope>,
    server: DuplexStream,
    selector: Arc<ClientProxySelector>,
) -> Forwarding {
    let admission = StreamAdmission::new(resources.try_stream().unwrap(), Duration::from_secs(1));
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        process_stream_with_permit(
            server,
            Arc::new(FlushOnlyHandler(selector)),
            Arc::new(PendingResolver),
            admission,
            &resources,
        )
        .await
    }))
}
#[tokio::test]
async fn sniff_failures_close_socks_and_connect_without_a_second_reply() {
    let resources = resources();
    for socks in [true, false] {
        for blocked in [true, false] {
            let error = (!blocked).then_some(io::ErrorKind::ConnectionRefused);
            timeout(
                Duration::from_secs(5),
                failed_sniff(resources.clone(), socks, error),
            )
            .await
            .unwrap();
        }
    }
}
async fn failed_sniff(resources: Arc<ResourceScope>, socks: bool, error: Option<io::ErrorKind>) {
    let selector = failure_selector(true, error);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let handler = proxy(socks, selector, resolver.clone(), &resources);
    let (mut peer, server) = spawn_stream(resources, handler, resolver);
    handshake(&mut peer, socks).await;
    peer.write_all(&crate::sniff::tests::hello(&rustls::version::TLS13, true))
        .await
        .unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert!(reply.is_empty(), "second reply after optimistic success");
    let result = server.await.unwrap();
    if error.is_none() {
        result.unwrap();
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }
}
