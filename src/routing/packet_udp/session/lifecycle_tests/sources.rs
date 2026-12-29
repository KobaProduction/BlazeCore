use super::*;
use crate::address::NetLocationMask;
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::tcp::chain_builder::build_direct_chain_group;
use tokio::net::UdpSocket;
#[derive(Debug)]
struct GatedResolver(mpsc::UnboundedSender<Resolution>);

type Resolution = tokio::sync::oneshot::Sender<Vec<SocketAddr>>;

impl Resolver for GatedResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let (reply, resolved) = tokio::sync::oneshot::channel();
        self.0.send(reply).unwrap();
        Box::pin(async move {
            resolved
                .await
                .map_err(|_| io::Error::other("test resolver response dropped"))
        })
    }
}

type Resolutions = mpsc::UnboundedReceiver<Resolution>;
fn gated_routes() -> (PacketRoute, Resolutions) {
    let (requests, resolutions) = mpsc::unbounded_channel();
    let resolver: Arc<dyn Resolver> = Arc::new(GatedResolver(requests));
    let resources = crate::resources::test_support::new_scope(Default::default());
    let direct = || build_direct_chain_group(resolver.clone(), &resources);
    let selector = Arc::new(ClientProxySelector::new(vec![
        ConnectRule::new(
            vec![NetLocationMask::from("192.0.2.0/24").unwrap()],
            ConnectAction::new_allow(
                Some(NetLocation::from_str("gated.invalid:53", None).unwrap()),
                direct(),
            ),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
            ConnectAction::new_allow(None, direct()),
        ),
    ]));
    (PacketRoute::new(selector, resolver), resolutions)
}
async fn assert_udp_payload(socket: &tokio::net::UdpSocket, value: u8) {
    let mut payload = [0; 1];
    assert_eq!(socket.recv(&mut payload).await.unwrap(), 1);
    assert_eq!(payload, [value]);
}

fn gated_manager(
    limits: PacketResourceLimits,
) -> (PacketUdpManager, Resolutions, mpsc::Receiver<PacketBuffer>) {
    let (route, resolutions) = gated_routes();
    let stack = Stack::routed(route, 1, limits);
    (stack.manager, resolutions, stack.output)
}
const BURST: u8 = 32;
struct Burst {
    session: Session,
    limits: DestinationLimits,
    bytes: Arc<Budget>,
    received: mpsc::Receiver<DestinationResponse>,
    resolutions: Resolutions,
}
impl Burst {
    fn new() -> Self {
        let (route, resolutions) = gated_routes();
        let limits = destination_limits(4);
        let (tasks, received) = tracked_responses();
        let session = Self::start(route, tasks, limits.clone());
        let bytes = Arc::new(Budget::new(Some(64)));
        Self {
            session,
            limits,
            bytes,
            received,
            resolutions,
        }
    }
    fn start(route: PacketRoute, tasks: DestinationTasks, limits: DestinationLimits) -> Session {
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
        let handle = tokio::spawn(session_task(endpoints().peer, rx, tasks, route, limits));
        Session {
            peer: Default::default(),
            tx,
            backlog: Arc::new(Semaphore::new(CHANNEL_SIZE)),
            handle,
            last_active: Instant::now(),
        }
    }
    fn send(&self, destination: SocketAddr, value: u8) {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[value]), &self.bytes, true)
                .unwrap();
        assert!(self.session.try_send(destination, packet).is_ok());
    }
    async fn queue(&mut self, established: &UdpSocket, fresh: &UdpSocket) -> Resolution {
        let delayed = "192.0.2.1:53".parse().unwrap();
        let established_addr = established.local_addr().unwrap();
        self.send(established_addr, 1);
        assert_udp_payload(established, 1).await;

        self.send(delayed, 2);
        let release = self.resolutions.recv().await.unwrap();
        // Retain a bounded FIFO for this destination while serving other flows.
        for value in 3..2 + BURST {
            self.send(delayed, value);
        }
        self.send(established_addr, 8);
        self.send(fresh.local_addr().unwrap(), 9);
        assert_udp_payload(established, 8).await;
        assert_udp_payload(fresh, 9).await;
        release
    }
    fn check_pending(&mut self) {
        assert_eq!(
            self.session.backlog.available_permits(),
            CHANNEL_SIZE - usize::from(BURST)
        );
        assert_eq!(self.bytes.available_permits(), 64 - usize::from(BURST));
        assert!(self.resolutions.try_recv().is_err());
    }
    async fn abort(mut self) {
        let abandoned = "192.0.2.2:53".parse().unwrap();
        self.send(abandoned, 10);
        let mut cancelled = self.resolutions.recv().await.unwrap();
        assert_eq!(self.limits.total.available_permits(), 0);
        self.session.handle.abort();
        assert!((&mut self.session.handle).await.unwrap_err().is_cancelled());
        cancelled.closed().await;
        assert!(self.received.recv().await.is_none());
        assert_eq!(self.session.backlog.available_permits(), CHANNEL_SIZE);
        assert_eq!(self.limits.total.available_permits(), 4);
        assert_eq!(self.bytes.available_permits(), 64);
    }
}
#[tokio::test]
async fn pending_destination_setup_retains_a_burst_without_stalling_other_flows() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut burst = Burst::new();
        let established = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fresh = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let release = burst.queue(&established, &fresh).await;
        burst.check_pending();
        release.send(vec![resolved.local_addr().unwrap()]).unwrap();
        for value in 2..2 + BURST {
            assert_udp_payload(&resolved, value).await;
        }
        burst.abort().await;
    })
    .await
    .unwrap();
}

async fn blocked_sources(
    manager: &mut PacketUdpManager,
    resolutions: &mut Resolutions,
) -> Vec<Resolution> {
    let delayed = "192.0.2.1:53".parse().unwrap();
    let mut blocked = Vec::new();
    for port in 10000..10016 {
        let source = SocketAddr::from(([10, 0, 0, 2], port));
        manager.handle_packet(source, delayed, PacketBuffer::copy_from_slice(&[1]));
        blocked.push(resolutions.recv().await.unwrap());
    }
    blocked
}
async fn fresh_source(manager: &mut PacketUdpManager, port: u16, value: u8) {
    let fresh = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    manager.handle_packet(
        SocketAddr::from(([10, 0, 0, 2], port)),
        fresh.local_addr().unwrap(),
        PacketBuffer::copy_from_slice(&[value]),
    );
    assert_udp_payload(&fresh, value).await;
}
#[tokio::test]
async fn slow_packet_udp_sources_do_not_block_a_seventeenth_source() {
    tokio::time::timeout(Duration::from_secs(5), slow_sources())
        .await
        .unwrap();
}
async fn slow_sources() {
    let (mut manager, mut resolutions, mut output) = gated_manager(PacketResourceLimits {
        max_udp_destinations: Some(17),
        max_udp_queued_bytes: Some(65535),
        ..Default::default()
    });
    let total = manager.destination_counter();
    let bytes = manager.queued_bytes.clone();
    let blocked = blocked_sources(&mut manager, &mut resolutions).await;
    assert_eq!(total.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 65535 - 16);
    fresh_source(&mut manager, 10016, 2).await;
    drop(manager);
    for mut cancelled in blocked {
        cancelled.closed().await;
    }
    assert!(output.recv().await.is_none());
    assert_eq!(total.available_permits(), 17);
    assert_eq!(bytes.available_permits(), 65535);
}

async fn block_destinations(
    manager: &mut PacketUdpManager,
    resolutions: &mut Resolutions,
) -> Vec<Resolution> {
    let source = "10.0.0.2:10000".parse().unwrap();
    let mut send = |destination, value| {
        manager.handle_packet(source, destination, PacketBuffer::copy_from_slice(&[value]));
    };
    for suffix in 1..=16 {
        send(SocketAddr::from(([192, 0, 2, suffix], 53)), suffix);
    }
    let mut blocked = Vec::new();
    for _ in 0..16 {
        blocked.push(resolutions.recv().await.unwrap());
    }
    let waiting = "192.0.2.100:53".parse().unwrap();
    send(waiting, 2);
    send(waiting, 3);
    wait_for_source_queue_to_drain(manager, &source).await;
    blocked
}
async fn check_released(resolutions: &mut Resolutions) {
    let ready = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let release = resolutions.recv().await.unwrap();
    release.send(vec![ready.local_addr().unwrap()]).unwrap();
    assert_udp_payload(&ready, 2).await;
    assert_udp_payload(&ready, 3).await;
}
#[tokio::test]
async fn waiting_destination_does_not_consume_the_last_global_slot() {
    tokio::time::timeout(Duration::from_secs(5), waiting_slot())
        .await
        .unwrap();
}
async fn waiting_slot() {
    let (mut manager, mut resolutions, _output) = gated_manager(PacketResourceLimits {
        max_udp_destinations: Some(17),
        ..Default::default()
    });
    let mut blocked = block_destinations(&mut manager, &mut resolutions).await;
    assert_eq!(manager.destination_counter().available_permits(), 1);
    assert!(resolutions.try_recv().is_err());
    fresh_source(&mut manager, 10001, 4).await;
    assert_eq!(manager.destination_counter().available_permits(), 0);

    // A failed setup frees a slot too. The next destination receives both packets.
    drop(blocked.pop().unwrap());
    check_released(&mut resolutions).await;
}
async fn wait_for_source_queue_to_drain(manager: &PacketUdpManager, source: &SocketAddr) {
    while manager.sessions.peek(source).unwrap().tx.capacity() < CHANNEL_SIZE {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn waiting_destination_can_open_after_failed_setup_releases_a_slot() {
    for limits in [
        PacketResourceLimits {
            max_udp_destinations_per_session: Some(1),
            ..Default::default()
        },
        PacketResourceLimits {
            max_udp_destinations: Some(1),
            ..Default::default()
        },
    ] {
        tokio::time::timeout(Duration::from_secs(5), retry(limits))
            .await
            .unwrap();
    }
}
async fn retry(limits: PacketResourceLimits) {
    let (mut manager, mut resolutions, _output) = gated_manager(limits);
    let source = "10.0.0.2:10000".parse().unwrap();
    let delayed = "192.0.2.1:53".parse().unwrap();
    manager.handle_packet(source, delayed, PacketBuffer::copy_from_slice(&[1]));
    let blocked = resolutions.recv().await.unwrap();
    let ready = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    manager.handle_packet(
        source,
        ready.local_addr().unwrap(),
        PacketBuffer::copy_from_slice(&[2]),
    );
    wait_for_source_queue_to_drain(&manager, &source).await;
    let backlog = &manager.sessions.peek(&source).unwrap().backlog;
    assert_eq!(backlog.available_permits(), CHANNEL_SIZE - 2);
    drop(blocked);
    assert_udp_payload(&ready, 2).await;
    assert_eq!(backlog.available_permits(), CHANNEL_SIZE);
}
