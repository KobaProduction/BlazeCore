use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Debug)]
struct SlowResolver(Arc<AtomicUsize>);
impl Resolver for SlowResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            Ok(vec!["192.0.2.1:443".parse().unwrap()])
        })
    }
}
fn request(target: NetLocation, timeout: Duration) -> super::super::raw::Request {
    super::super::raw::Request {
        target,
        source: None,
        prefix: Vec::new(),
        success: None,
        failure: None,
        need_flush: false,
        timeout,
    }
}
fn failed_group() -> ClientChainGroup {
    ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(FailedConnector(
            io::ErrorKind::ConnectionRefused,
        )))],
        Vec::new(),
    )])
}
fn sniff_selector(context: Arc<crate::dns::DnsContext>) -> Arc<ClientProxySelector> {
    let mut fallback = ConnectRule::new(vec![NetLocationMask::ANY], ConnectAction::Block);
    fallback.policy_default = Some(blazecore_domain::routing::DomainStrategy::IpOnDemand);
    Arc::new(
        ClientProxySelector::new(vec![
            ConnectRule::new(
                vec![NetLocationMask::from("never.example").unwrap()],
                ConnectAction::Block,
            ),
            ConnectRule::new(
                vec![NetLocationMask::from("192.0.2.1").unwrap()],
                ConnectAction::new_allow(None, failed_group()),
            ),
            fallback,
        ])
        .with_sniff(true)
        .with_fake_dns_context(Some(context))
        .unwrap(),
    )
}
async fn delayed_request(mut peer: tokio::io::DuplexStream) {
    tokio::time::sleep(Duration::from_millis(40)).await;
    peer.write_all(b"GET / HTTP/1.1\r\nHost: sniff.example\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
}
#[tokio::test(start_paused = true)]
async fn raw_sniff_and_dns_share_one_route_deadline() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver: Arc<dyn Resolver> = Arc::new(SlowResolver(calls.clone()));
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let synthetic = context.allocate("restored.example", false).unwrap();
    let selector = sniff_selector(context);
    let service = IngressCapability::from(selector).bind(resolver);
    let (stream, peer) = tokio::io::duplex(256);
    let writer = tokio::spawn(delayed_request(peer));
    let started = tokio::time::Instant::now();
    let request = request(
        NetLocation::from_ip_addr(synthetic, 443),
        Duration::from_millis(60),
    );
    let result = super::super::raw::setup(&service, Box::new(stream), request).await;
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(started.elapsed(), Duration::from_millis(60));
    writer.await.unwrap();
}

fn tls_only_group() -> ClientChainGroup {
    use blazecore_domain::anti_dpi::{
        ProfileStrategies, ProtocolBranch, Strategy, StreamStrategy, TlsRecordPlan,
        UnmatchedProtocol,
    };

    let tls = Strategy::Stream(StreamStrategy::TlsRecordSplit(
        TlsRecordPlan::new(None, &[]).unwrap(),
    ));
    let profiles = ProfileStrategies::tcp_by_protocol_branches(
        Some(ProtocolBranch::Profile(tls)),
        Some(ProtocolBranch::Reject),
        None,
        UnmatchedProtocol::Pass,
    );
    failed_group().with_anti_dpi(Some(profiles.unwrap()))
}
fn reject_http() -> ClientProxySelector {
    let predicate = crate::rules::Compiler::default()
        .compile(crate::rules::Expression::Protocol(vec![
            crate::rules::Protocol::Tls,
            crate::rules::Protocol::Http,
        ]))
        .unwrap();
    ClientProxySelector::new(vec![ConnectRule::compiled(
        predicate,
        false,
        ConnectAction::new_allow(
            Some(NetLocation::from_str("unresolved.test:443", None).unwrap()),
            tls_only_group(),
        ),
    )])
    .with_sniff(false)
}
#[tokio::test]
async fn raw_explicit_http_reject_precedes_egress_resolution_and_dial() {
    let selector = reject_http();
    let calls = Arc::new(AtomicUsize::new(0));
    let service =
        IngressCapability::from(Arc::new(selector)).bind(Arc::new(SlowResolver(calls.clone())));
    let (stream, _peer) = tokio::io::duplex(128);
    let mut request = request(
        NetLocation::from_str("127.0.0.1:443", None).unwrap(),
        Duration::from_secs(1),
    );
    request.prefix = b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n".to_vec();

    let result = super::super::raw::setup(&service, Box::new(stream), request).await;
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        error.to_string(),
        "failed to setup client stream to 127.0.0.1:443: HTTP rejected by the explicit TCP branch of the selected anti_dpi binding"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

async fn stalled(
    service: IngressService,
    stream: tokio::io::DuplexStream,
) -> io::Result<Option<super::super::native_quic::Established>> {
    use super::super::native_quic::{self, Reply};
    native_quic::setup(
        service,
        Box::new(stream),
        &NetLocation::from_str("192.0.2.1:443", None).unwrap(),
        Vec::new(),
        Reply::Hysteria2(|success, _| {
            assert!(success);
            vec![1; 16]
        }),
    )
    .await
}
#[tokio::test]
async fn native_quic_releases_route_services_before_a_stalled_success_reply() {
    let (selector, resolver, _) = notes_fixture("success");
    let selector = Arc::new(selector);
    let weak_selector = Arc::downgrade(&selector);
    let weak_resolver = Arc::downgrade(&resolver);
    let service = IngressCapability::from(selector).bind(resolver);
    let (stream, mut peer) = tokio::io::duplex(1);
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stalled(service, stream)));
    let mut first = [0];
    tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, [1]);
    assert!(!task.is_finished());
    assert!(weak_selector.upgrade().is_none());
    assert!(weak_resolver.upgrade().is_none());
}

async fn connected(
    service: &IngressService,
    stream: tokio::io::DuplexStream,
) -> (Box<dyn AsyncStream>, RoutedTcp) {
    super::super::raw::setup(
        service,
        Box::new(stream),
        request(
            NetLocation::from_str("192.0.2.1:443", None).unwrap(),
            Duration::from_secs(1),
        ),
    )
    .await
    .unwrap()
    .unwrap()
}
#[tokio::test]
async fn connected_stream_does_not_retain_scoped_selector_or_resolver() {
    let (selector, resolver, registry) = notes_fixture("success");
    let selector = Arc::new(selector);
    let weak_selector = Arc::downgrade(&selector);
    let weak_resolver = Arc::downgrade(&resolver);
    let service = IngressCapability::from(selector).bind(resolver);
    let (stream, _peer) = tokio::io::duplex(256);
    let (server, routed) = connected(&service, stream).await;
    drop(service);
    assert!(weak_selector.upgrade().is_none());
    assert!(weak_resolver.upgrade().is_none());
    assert!(routed.setup.is_some());
    assert_eq!(registry.snapshot(0).connections.len(), 1);
    drop((server, routed));
    assert!(registry.snapshot(0).connections.is_empty());
}
