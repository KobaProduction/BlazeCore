use super::*;
use crate::outbound_selection::{AutoProfile, NamedProfile, ProbePlan, ProbeTransport};
use crate::routing::ingress::is_policy_block;
use crate::rules::{Compiler, Expression, Network};
use crate::sniff::QuicVersion;
use crate::socket_util::EgressSockets;
use blazecore_domain::anti_dpi::{DatagramStrategy, Strategy};
#[derive(Clone, Copy)]
enum Framing {
    Session,
    Targeted,
}
#[tokio::test]
async fn protocol_blocks_are_not_destination_cached_and_active_flows_stay_pinned() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for framing in [Framing::Targeted, Framing::Session] {
            for allow in [true, false] {
                check_rule(framing, allow).await;
            }
        }
    })
    .await
    .unwrap();
}
fn stun(
    socket: &UdpSocket,
    resolver: &Arc<dyn Resolver>,
    allow_stun: bool,
) -> Arc<ClientProxySelector> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let expression = Expression::from_config(serde_json::json!({"protocol": "stun"}))
        .unwrap()
        .inverted(!allow_stun);
    let destination = NetLocation::from_ip_addr(
        "127.0.0.1".parse().unwrap(),
        socket.local_addr().unwrap().port(),
    );
    let group = build_direct_chain_group(resolver.clone(), &resources);
    let rule = ConnectRule::compiled(
        Compiler::default().compile(expression).unwrap(),
        false,
        ConnectAction::new_allow(Some(destination), group),
    );
    Arc::new(ClientProxySelector::with_options(vec![rule], true))
}

async fn check_rule(framing: Framing, allow_stun: bool) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let selector = stun(&socket, &resolver, allow_stun);
    let source = PacketSource::default();
    let mut server = match framing {
        Framing::Targeted => ServerStream::Targeted(Box::new(source.clone())),
        Framing::Session => ServerStream::Session(Box::new(source.clone())),
    };
    let mut router = router_fixture(&mut server, selector, resolver, false);
    let (allowed, blocked) = samples(allow_stun);
    check_cache(&mut router, &source, &allowed, &blocked).await;
    check_peer(&socket, [&allowed, &blocked]).await;
}
fn samples(allow_stun: bool) -> (Vec<u8>, Vec<u8>) {
    let stun = crate::sniff::udp::tests::stun_packet();
    let ordinary = b"ordinary".to_vec();
    if allow_stun {
        (stun, ordinary)
    } else {
        (ordinary, stun)
    }
}
async fn check_cache(
    router: &mut UdpRouter<'_>,
    source: &PacketSource,
    allowed: &[u8],
    blocked: &[u8],
) {
    let destination = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    start(router, &destination, 1, blocked);
    assert!(router.startup.pending.is_empty());
    assert!(router.sessions.is_empty());
    assert!(router.blocked.is_empty());
    router.blocked.put(destination.clone(), ());
    start(router, &destination, 1, allowed);
    connected(router).await;
    queue(source, &destination, blocked);
    written(router).await;
}
async fn check_peer(socket: &UdpSocket, packets: [&[u8]; 2]) {
    let mut first_peer = None;
    for expected in packets {
        let mut bytes = [0; 4096];
        let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..len], expected);
        assert_eq!(*first_peer.get_or_insert(peer), peer);
    }
}

fn probe_plan(destination: &NetLocation) -> ProbePlan {
    ProbePlan {
        url: "https://127.0.0.1/probe".parse().unwrap(),
        target: destination.clone(),
        tls: Arc::new(crate::anti_dpi_probe::probe_tls_config(None).unwrap()),
        candidates: vec![NamedProfile {
            name: "repeat".into(),
            strategy: Strategy::Datagram(DatagramStrategy::QuicInitialRepeat(Default::default())),
        }],
        fallback: None,
        transport: ProbeTransport::Http3,
        quic_version: QuicVersion::V2,
    }
}
fn quic_selector(
    resolver: &Arc<dyn Resolver>,
    destination: &NetLocation,
) -> Arc<ClientProxySelector> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let plan = probe_plan(destination);
    let group = crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), &resources)
        .with_anti_dpi_auto(Some(AutoProfile::new(
            Arc::new(plan),
            Arc::clone(&resources),
            EgressSockets::Standalone,
        )));
    quic_rules(group)
}
fn quic_rules(group: crate::client_proxy_chain::ClientChainGroup) -> Arc<ClientProxySelector> {
    let mut compiler = Compiler::default();
    let auto_rule = compiler
        .compile(Expression::All(vec![
            Expression::Network(vec![Network::Udp]),
            Expression::Domain(vec!["example.com".into()]),
            Expression::DestinationPort(vec![443]),
        ]))
        .unwrap();
    let block_rule = compiler.compile(Expression::AnyDestination(true)).unwrap();
    Arc::new(
        ClientProxySelector::new(vec![
            ConnectRule::compiled(auto_rule, false, ConnectAction::new_allow(None, group)),
            ConnectRule::compiled(block_rule, false, ConnectAction::Block),
        ])
        .with_sniff(true),
    )
}
#[tokio::test]
async fn udp_block_without_sni_does_not_hide_a_later_quic_auto_route() {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let destination = NetLocation::from_str("127.0.0.1:443", None).unwrap();
    let selector = quic_selector(&resolver, &destination);
    assert!(!selector.has_protocol_rules());

    let ordinary = b"ordinary";
    let initial = blazecore_test_support::quic::rfc9369_v2_client_initial();
    check_evidence(&selector, &resolver, &destination, ordinary, &initial).await;
    let mut server = ServerStream::Targeted(Box::new(PacketSource::default()));
    let mut router = router_fixture(&mut server, selector, resolver, false);
    start(&mut router, &destination, 0, ordinary);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    router.poll_pending_creates(&mut cx);
    assert!(router.startup.pending.is_empty());
    assert!(router.sessions.is_empty());

    // Admission must allow the next packet to reach selection, without dialing the peer here.
    start(&mut router, &destination, 0, &initial);
    assert_eq!(router.startup.pending.len(), 1);
    assert!(router.blocked.peek(&destination).is_none());
}
async fn check_evidence(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    destination: &NetLocation,
    ordinary: &[u8],
    initial: &[u8],
) {
    let datagrams = DatagramCapability::new(selector, resolver);
    let target = datagrams
        .prepare_association(destination.clone(), ordinary)
        .unwrap();
    assert!(
        matches!(datagrams.connect(target, true, None).await, Err(error) if is_policy_block(&error))
    );
    let mut target = datagrams
        .prepare_association(destination.clone(), initial)
        .unwrap();
    let hint = target.hint_mut().unwrap();
    assert_eq!(hint.hostname.as_deref(), Some("example.com"));
    assert!(hint.auto_initial_verified(destination, QuicVersion::V2));
}
