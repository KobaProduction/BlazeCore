use super::*;
use crate::dns::DnsContext;
use crate::dns::fake_ip::FakeIpOptions;
fn mappings(resolver: &Arc<dyn Resolver>) -> Arc<DnsContext> {
    Arc::new(
        DnsContext::new(
            FakeIpOptions {
                ipv4_range: Some("198.18.0.0/29".into()),
                max_entries: 1,
                ..Default::default()
            },
            resolver.clone(),
        )
        .unwrap(),
    )
}
fn policy(
    context: &Arc<DnsContext>,
    socket: &UdpSocket,
    resolver: &Arc<dyn Resolver>,
) -> Arc<ClientProxySelector> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    Arc::new(
        ClientProxySelector::new(vec![ConnectRule::new(
            vec![crate::address::NetLocationMask::from("allowed.example").unwrap()],
            ConnectAction::new_allow(
                Some(NetLocation::from_ip_addr(
                    "127.0.0.1".parse().unwrap(),
                    socket.local_addr().unwrap().port(),
                )),
                crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), &resources),
            ),
        )])
        .with_fake_dns_context(Some(context.clone()))
        .unwrap(),
    )
}
#[tokio::test]
async fn fake_unknown_and_blocked_routes_recover_without_poisoning_wire_cache() {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let context = mappings(&resolver);
    let selector = policy(&context, &socket, &resolver);
    let source = PacketSource::default();
    let mut server = ServerStream::Targeted(Box::new(source.clone()));
    let mut router = router_fixture(&mut server, selector, resolver, false);
    let wire = NetLocation::from_ip_addr(context.allocate("old.example", false).unwrap(), 443);
    context.allocate("eviction.example", false).unwrap();
    check_blocked(&mut router, &context, &wire);
    recover(&mut router, &context, &wire).await;
    assert_evicted(&context, &wire);
    queue(&source, &wire, b"pinned");
    tokio::time::timeout(Duration::from_secs(1), written(&mut router))
        .await
        .unwrap();
    check_packets(&socket).await;
}
fn assert_evicted(context: &DnsContext, wire: &NetLocation) {
    context.allocate("replacement.example", false).unwrap();
    assert!(
        context
            .restore(wire.to_socket_addr_nonblocking().unwrap().ip())
            .is_err()
    );
}
fn check_blocked(router: &mut UdpRouter<'_>, context: &DnsContext, wire: &NetLocation) {
    for name in [None, Some("blocked.example")] {
        if let Some(name) = name {
            for n in 0..3 {
                context
                    .allocate(&format!("before-block{n}.example"), false)
                    .unwrap();
            }
            assert_eq!(
                context.allocate(name, false).unwrap(),
                wire.to_socket_addr_nonblocking().unwrap().ip()
            );
        }
        start(router, wire, 0, b"blocked");
        assert!(router.startup.pending.is_empty());
        assert!(router.sessions.is_empty());
        assert!(router.blocked.is_empty());
    }
}
async fn recover(router: &mut UdpRouter<'_>, context: &DnsContext, wire: &NetLocation) {
    for n in 0..4 {
        context
            .allocate(&format!("unused{n}.example"), false)
            .unwrap();
    }
    assert_eq!(
        context.allocate("allowed.example", false).unwrap(),
        wire.to_socket_addr_nonblocking().unwrap().ip()
    );
    // Even a stale wire-keyed policy entry must not hide the new mapping.
    router.blocked.put(wire.clone(), ());
    start(router, wire, 0, b"first");
    tokio::time::timeout(Duration::from_secs(1), connected(router))
        .await
        .unwrap();
    assert_eq!(&router.sessions.first().unwrap().1.reply_identity, wire);
}
async fn check_packets(socket: &UdpSocket) {
    for expected in [b"first".as_slice(), b"pinned".as_slice()] {
        let mut bytes = [0; 32];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..len], expected);
    }
}
