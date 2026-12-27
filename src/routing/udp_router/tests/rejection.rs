use super::*;
use crate::address::NetLocationMask;
use crate::control::catalog::RuleDescription;
use blazecore_domain::anti_dpi::{ProfileStrategies, UdpProtocolProfiles, UnmatchedProtocol};

fn strict_description(registry: &Arc<FlowRegistry>) -> Arc<RuleDescription> {
    Arc::new(RuleDescription {
        payload: "strict".into(),
        proxy: "DIRECT".into(),
        context: Some(Arc::new(FlowContext {
            registry: registry.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        })),
    })
}

fn selector(
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
    registry: &Arc<FlowRegistry>,
    origin_addr: SocketAddr,
) -> Arc<ClientProxySelector> {
    let protocols =
        UdpProtocolProfiles::new(Some(Default::default()), None, UnmatchedProtocol::Reject)
            .unwrap();
    let strict = build_direct_chain_group(resolver.clone(), resources)
        .with_anti_dpi(ProfileStrategies::udp_by_protocol(None, protocols))
        .with_description(Some(strict_description(registry)));
    let ordinary = build_direct_chain_group(resolver.clone(), resources);
    let rewrite = NetLocation::from_ip_addr(origin_addr.ip(), origin_addr.port());
    Arc::new(ClientProxySelector::new(vec![
        ConnectRule::new(
            vec![NetLocationMask::from("strict.test").unwrap()],
            ConnectAction::new_allow(None, strict),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("healthy.test").unwrap()],
            ConnectAction::new_allow(Some(rewrite), ordinary),
        ),
    ]))
}

fn check_pinned(router: &UdpRouter<'_>, strict_target: &NetLocation, registry: &Arc<FlowRegistry>) {
    let SessionLookup::ByDestination(lookup) = &router.session_lookup else {
        unreachable!()
    };
    assert!(matches!(
        lookup.get(strict_target),
        Some(KeyState::Active(0))
    ));
    assert_eq!(router.sessions.len(), 1);
    assert!(router.sessions[&0].remote.flow().is_none());
    assert!(router.startup.pending.is_empty());
    check_snapshot(registry);
}
fn check_snapshot(registry: &Arc<FlowRegistry>) {
    let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
    assert_eq!(snapshot["connections"], serde_json::json!([]));
    assert_eq!(
        snapshot["blazecoreAntiDpiRejects"],
        serde_json::json!({"tcpFlows": 0, "udpDestinations": 1})
    );
}

fn reject(
    router: &mut UdpRouter<'_>,
    source: &PacketSource,
    registry: &Arc<FlowRegistry>,
    calls: &AtomicUsize,
) {
    let strict_target = NetLocation::from_str("strict.test:443", None).unwrap();
    for packet in [b"unmatched".as_slice(), b"next"] {
        queue(source, &strict_target, packet);
        pending(router);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        check_pinned(router, &strict_target, registry);
    }
}

async fn deliver(router: &mut UdpRouter<'_>, source: &PacketSource, origin: &UdpSocket) {
    let healthy_target = NetLocation::from_str("healthy.test:443", None).unwrap();
    queue(source, &healthy_target, b"healthy");
    let mut storage = [0; 32];
    let mut buffer = ReadBuf::new(&mut storage);
    tokio::time::timeout(
        Duration::from_secs(2),
        futures::future::poll_fn(|cx| {
            assert!(Pin::new(&mut *router).poll(cx).is_pending());
            origin.poll_recv_from(cx, &mut buffer)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(buffer.filled(), b"healthy");
    assert_eq!(router.sessions.len(), 2);
}

#[tokio::test]
async fn buffered_udp_rejection_skips_egress_dns_and_keeps_the_destination_pinned() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver: Arc<dyn Resolver> = Arc::new(CountingFailingResolver {
        calls: Arc::clone(&calls),
    });
    let registry = Arc::new(FlowRegistry::default());
    let origin = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let selector = selector(&resolver, &resources, &registry, origin_addr);
    let source = PacketSource::default();
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = UdpRouter::new(&mut server, selector, resolver, false, &resources);
    reject(&mut router, &source, &registry, &calls);
    deliver(&mut router, &source, &origin).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
