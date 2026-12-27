use super::*;
use crate::address::NetLocationMask;
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::ip_stack::udp_packet::{build_udp_packet, parse_udp_packet};
use crate::rules::{Compiler, Expression};
use crate::tcp::chain_builder::build_direct_chain_group;
use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;
use tokio::net::UdpSocket;

pub(super) async fn hybrid_quinn_initials() -> [Vec<u8>; 2] {
    capture_hybrid_initials(0).await
}

fn hybrid_tls(additional_alpn: u8) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    if additional_alpn != 0 {
        tls.alpn_protocols =
            blazecore_test_support::quic::h3_alpn_with_extra_offers(additional_alpn);
    }
    tls
}
fn configuration(additional_alpn: u8) -> quinn::ClientConfig {
    let tls = hybrid_tls(additional_alpn);
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    config
}
async fn capture_hybrid_initials<const DATAGRAMS: usize>(
    additional_alpn: u8,
) -> [Vec<u8>; DATAGRAMS] {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(configuration(additional_alpn));
    let _connecting = client
        .connect(sink.local_addr().unwrap(), "quic.test")
        .unwrap();
    let mut flight = std::array::from_fn(|_| Vec::new());
    let mut buffer = [0; 2048];
    for datagram in &mut flight {
        let length = sink.recv(&mut buffer).await.unwrap();
        datagram.extend_from_slice(&buffer[..length]);
    }
    client.close(0u32.into(), b"");
    assert_ne!(flight[0], flight[1]);
    assert_partial(&flight[0]);
    flight
}
fn assert_partial(first: &[u8]) {
    assert!(
        crate::sniff::udp::inspect(first, true, crate::sniff::udp::QuicRetention::Flight)
            .expect("the first datagram must be a QUIC Initial")
            .pending_initial
            .is_some(),
        "the first datagram must contain only part of the ClientHello"
    );
}

fn hostname_rule() -> Expression {
    Expression::from_config(serde_json::json!({
        "all": [{"protocol": "quic"}, {"domain": ["quic.test"]}]
    }))
    .unwrap()
}
fn quic_hostname_selector(
    named: SocketAddr,
    resolver: &Arc<dyn Resolver>,
) -> Arc<ClientProxySelector> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let direct = || build_direct_chain_group(resolver.clone(), &resources);
    let expression = hostname_rule();
    let named = NetLocation::from_ip_addr(named.ip(), named.port());
    let selector = ClientProxySelector::new(vec![
        ConnectRule::compiled(
            Compiler::default().compile(expression).unwrap(),
            false,
            ConnectAction::new_allow(Some(named), direct()),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
            ConnectAction::new_allow(None, direct()),
        ),
    ]);
    Arc::new(selector.with_sniff(true))
}

async fn enqueue_partial(
    input: &mpsc::Sender<PacketBuffer>,
    fallback: &UdpSocket,
    datagram: &[u8],
) -> Instant {
    let source = "10.0.0.2:1235".parse().unwrap();
    let destination = fallback.local_addr().unwrap();
    let packet =
        crate::ip_stack::udp_packet::build_udp_packet(datagram, source, destination).unwrap();
    let slot = input.reserve().await.unwrap();
    let enqueued = Instant::now();
    slot.send(packet);
    enqueued
}
async fn assert_partial_quic_falls_back_after_peek_timeout(
    input: &mpsc::Sender<PacketBuffer>,
    named: &tokio::net::UdpSocket,
    fallback: &tokio::net::UdpSocket,
    datagram: &[u8],
) {
    let enqueued = enqueue_partial(input, fallback, datagram).await;
    let mut received = [0; 2048];
    let length = fallback.recv(&mut received).await.unwrap();
    assert!(
        enqueued.elapsed() >= FIRST_DATAGRAM_PEEK.timeout,
        "the original destination received a partial Initial before the peek deadline"
    );
    assert_eq!(&received[..length], datagram);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), named.recv(&mut received))
            .await
            .is_err(),
        "the named origin received a partial Initial"
    );
}

#[tokio::test]
async fn packet_udp_routes_split_quic_initials_by_hostname_and_preserves_order() {
    tokio::time::timeout(Duration::from_secs(5), route_split_flight())
        .await
        .expect("packet UDP routing did not complete for the split or partial ClientHello");
}
async fn route_split_flight() {
    let flight = hybrid_quinn_initials().await;
    let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stack = named_stack(&named, flight.len());
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(stack.manager.run());
    let input = stack.input;
    send_flight(&flight, &input, &fallback).await;
    assert_named(&flight, &named, &fallback).await;
    assert_partial_quic_falls_back_after_peek_timeout(&input, &named, &fallback, &flight[0]).await;
    drop(input);
    tasks.join_next().await.unwrap().unwrap().unwrap();
}
fn named_stack(named: &UdpSocket, capacity: usize) -> Stack {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = quic_hostname_selector(named.local_addr().unwrap(), &resolver);
    Stack::routed(
        PacketRoute::new(selector, resolver),
        capacity,
        Default::default(),
    )
}
async fn send_flight(flight: &[Vec<u8>], input: &mpsc::Sender<PacketBuffer>, fallback: &UdpSocket) {
    let destination = fallback.local_addr().unwrap();
    let source = "10.0.0.2:1234".parse().unwrap();
    for datagram in flight {
        input
            .send(build_udp_packet(datagram, source, destination).unwrap())
            .await
            .unwrap();
    }
}
async fn assert_named(flight: &[Vec<u8>], named: &UdpSocket, fallback: &UdpSocket) {
    let mut received = [0; 2048];
    for datagram in flight {
        let length = named.recv(&mut received).await.unwrap();
        assert_eq!(&received[..length], datagram.as_slice());
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), fallback.recv(&mut received))
            .await
            .is_err(),
        "the original IP destination received a QUIC Initial"
    );
}
fn quic_reorder_selector(
    destination: SocketAddr,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
    datagrams: usize,
) -> ClientProxySelector {
    use blazecore_domain::anti_dpi::{
        DatagramStrategy, ProfileStrategies, QuicReorderBudget, Strategy,
    };

    let reorder = DatagramStrategy::QuicInitialReorder(
        QuicReorderBudget::new(100)
            .unwrap()
            .with_max_initial_datagrams(datagrams.try_into().unwrap())
            .unwrap(),
    );
    let direct = build_direct_chain_group(resolver, resources)
        .with_anti_dpi(Some(ProfileStrategies::single(Strategy::Datagram(reorder))));
    ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from(&destination.to_string()).unwrap()],
        ConnectAction::new_allow(None, direct),
    )])
}
fn reorder_stack(destination: SocketAddr, count: usize, capacity: usize) -> Stack {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = quic_reorder_selector(destination, resolver.clone(), &resources, count);
    let limits = PacketResourceLimits {
        max_udp_queued_bytes: Some(capacity),
        ..Default::default()
    };
    Stack::routed(
        PacketRoute::new(Arc::new(selector), resolver),
        count,
        limits,
    )
}

async fn observe_quic_initial_reorder_through_packet_udp_manager(flight: &[Vec<u8>]) {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let capacity = flight.iter().map(Vec::len).sum();
    let stack = reorder_stack(destination, flight.len(), capacity);
    let tracker = stack.manager.destination_tasks.tracker.clone();
    let queued_bytes = stack.manager.queued_bytes.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(stack.manager.run());
    let input = stack.input;
    let peer = send_reordered(&input, &origin, flight, &queued_bytes, &tracker).await;
    assert_reply(&origin, peer, stack.output).await;
    assert_eq!(queued_bytes.available_permits(), capacity);
    drop(input);
    tasks.join_next().await.unwrap().unwrap().unwrap();
    tracker.close();
    tracker.wait().await;
}
async fn assert_reply(
    origin: &UdpSocket,
    peer: SocketAddr,
    mut output: mpsc::Receiver<PacketBuffer>,
) {
    let destination = origin.local_addr().unwrap();
    let source = endpoints().peer;
    origin.send_to(b"packet UDP reply", peer).await.unwrap();
    let (reply, sender, recipient) = parse_udp_packet(output.recv().await.unwrap()).unwrap();
    assert_eq!(&*reply, b"packet UDP reply");
    assert_eq!((sender, recipient), (destination, source));
}
async fn send_reordered(
    input: &mpsc::Sender<PacketBuffer>,
    origin: &UdpSocket,
    flight: &[Vec<u8>],
    queued_bytes: &Budget,
    tracker: &TaskTracker,
) -> SocketAddr {
    let destination = origin.local_addr().unwrap();
    let source = endpoints().peer;
    let (last, prefix) = flight.split_last().unwrap();
    enqueue_flight_prefix(
        input,
        destination,
        prefix,
        queued_bytes,
        flight.iter().map(Vec::len).sum(),
    )
    .await;
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(!tracker.is_empty());
    assert_eq!(queued_bytes.available_permits(), last.len());
    input
        .try_send(build_udp_packet(last, source, destination).unwrap())
        .unwrap();
    expect_reversed_flight(origin, last, prefix).await
}

async fn enqueue_flight_prefix(
    input: &mpsc::Sender<PacketBuffer>,
    destination: SocketAddr,
    prefix: &[Vec<u8>],
    queued_bytes: &Budget,
    mut remaining: usize,
) {
    let source = endpoints().peer;
    for datagram in prefix {
        input
            .try_send(build_udp_packet(datagram, source, destination).unwrap())
            .unwrap();
        remaining -= datagram.len();
        while queued_bytes.available_permits() != remaining {
            tokio::task::yield_now().await;
        }
    }
}

async fn expect_reversed_flight(
    origin: &tokio::net::UdpSocket,
    last: &[u8],
    prefix: &[Vec<u8>],
) -> SocketAddr {
    let mut buffer = [0; 2048];
    let (length, peer) = origin.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..length], last);
    for expected in prefix.iter().rev() {
        let (length, same_peer) = origin.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], expected.as_slice());
        assert_eq!(peer, same_peer);
    }
    assert!(peer.ip().is_loopback());
    peer
}

async fn check_packet_udp_reorder<const DATAGRAMS: usize>(additional_alpn: u8) {
    // Keep virtual time frozen through native I/O, with a separate real-time bound.
    let (finished, pending) = std::sync::mpsc::channel::<()>();
    let mut watchdog =
        tokio::task::spawn_blocking(move || pending.recv_timeout(Duration::from_secs(8)));
    tokio::select! {
        biased;
        _ = &mut watchdog => panic!("packet UDP Initial reorder did not complete before timeout"),
        () = async {
            let flight = capture_hybrid_initials::<DATAGRAMS>(additional_alpn).await;
            observe_quic_initial_reorder_through_packet_udp_manager(&flight).await;
        } => {}
    }
    drop(finished);
    assert_eq!(
        watchdog.await.unwrap(),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    );
}

#[tokio::test(start_paused = true)]
async fn packet_udp_accepts_a_second_initial_while_the_first_flush_is_pending() {
    check_packet_udp_reorder::<2>(0).await;
}

#[tokio::test(start_paused = true)]
async fn packet_udp_retains_four_initial_permits_until_the_flight_flushes() {
    check_packet_udp_reorder::<4>(9).await;
}

#[tokio::test]
async fn packet_udp_discards_new_partial_quic_when_session_destination_limit_is_full() {
    let [first, _] = tokio::time::timeout(Duration::from_secs(5), hybrid_quinn_initials())
        .await
        .expect("Quinn did not send the split ClientHello");
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = quic_hostname_selector("127.0.0.1:4443".parse().unwrap(), &resolver);
    let datagrams = DatagramCapability::new(&selector, &resolver);
    let (mut destinations, _write_rx) = full();
    let bytes = Arc::new(Budget::new(Some(first.len())));
    let backlog = Arc::new(Semaphore::new(1));
    let packet = SessionPacket {
        packet: QueuedPacket::reserve(PacketBuffer::copy_from_slice(&first), &bytes, true).unwrap(),
        _slot: backlog.clone().try_acquire_owned().unwrap(),
    };
    assert_discard(&mut destinations, &datagrams, packet);
    assert_eq!(bytes.available_permits(), first.len());
    assert_eq!(backlog.available_permits(), 1);
}
fn full() -> (Destinations, mpsc::Receiver<QueuedPacket>) {
    let mut destinations = Destinations::default();
    let (write_tx, write_rx) = mpsc::channel(1);
    destinations.active.insert(
        NetLocation::from_str("127.0.0.1:443", None).unwrap(),
        DestinationEntry::Forwarding(ForwardingDestination {
            write_tx,
            handle: tokio::spawn(std::future::pending()),
        }),
    );
    (destinations, write_rx)
}
fn assert_discard(
    destinations: &mut Destinations,
    datagrams: &DatagramCapability<'_>,
    packet: SessionPacket,
) {
    let source = Source {
        peer: endpoints().peer,
        per_session: Some(1),
    };
    let target = NetLocation::from_str("127.0.0.1:8443", None).unwrap();
    assert!(
        destinations
            .route_packet(source, target, packet, datagrams)
            .is_none(),
        "a new inspection was started with the active destination limit already full"
    );
    assert_eq!(destinations.active.len(), 1);
    assert!(destinations.pending.is_empty());
    assert!(destinations.waiting.is_empty());
}
