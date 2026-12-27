use super::*;
use crate::address::NetLocationMask;
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use blazecore_domain::anti_dpi::{ProfileStrategies, UdpProtocolProfiles, UnmatchedProtocol};
const STEP: Duration = Duration::from_secs(1);

fn strict_route(denied_addr: SocketAddr) -> PacketRoute {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let protocols =
        UdpProtocolProfiles::new(Some(Default::default()), None, UnmatchedProtocol::Reject)
            .unwrap();
    let strict = crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), &resources)
        .with_anti_dpi(ProfileStrategies::udp_by_protocol(None, protocols));
    let selector = ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from(&denied_addr.to_string()).unwrap()],
        ConnectAction::new_allow(None, strict),
    )]);
    PacketRoute::new(Arc::new(selector), resolver)
}
struct Fixture {
    route: PacketRoute,
    tasks: DestinationTasks,
    response_rx: mpsc::Receiver<DestinationResponse>,
    source: Source,
    limits: DestinationLimits,
    bytes: Arc<Budget>,
    backlog: Arc<Semaphore>,
}
impl Fixture {
    fn new(route: PacketRoute) -> Self {
        let peer = "127.0.0.1:40000".parse().unwrap();
        let limits = destination_limits(2);
        let (tasks, response_rx) = tracked_responses();
        let source = Source {
            peer,
            per_session: limits.per_session,
        };
        Self {
            route,
            tasks,
            response_rx,
            source,
            limits,
            bytes: Arc::new(Budget::new(Some(64))),
            backlog: Arc::new(Semaphore::new(1)),
        }
    }
    fn packet(&self) -> SessionPacket {
        SessionPacket {
            packet: QueuedPacket::reserve(
                PacketBuffer::copy_from_slice(b"packet"),
                &self.bytes,
                true,
            )
            .unwrap(),
            _slot: self.backlog.clone().try_acquire_owned().unwrap(),
        }
    }
    fn send(&self, destinations: &mut Destinations, destination: &NetLocation) {
        let probe = destinations.route_packet(
            self.source,
            destination.clone(),
            self.packet(),
            &self.route.datagrams(),
        );
        assert!(probe.is_none());
    }
    async fn reject(&self, destinations: &mut Destinations, destination: &NetLocation) {
        self.send(destinations, destination);
        let opening = destinations.next_open(0, &self.limits).unwrap();
        let peer = self.source.peer;
        let (key, entry) =
            open_udp_destination(peer, opening, &self.route.datagrams(), &self.tasks).await;
        assert_eq!(&key, destination);
        assert!(matches!(&entry, Some(OpenedDestination::Rejected(_))));
        destinations.finish_open(peer, key, entry);
    }

    fn check_slot(&self) {
        assert_eq!(self.limits.total.available_permits(), 1);
        assert!(self.tasks.tracker.is_empty());
        assert_eq!(self.bytes.available_permits(), 64);
        assert_eq!(self.backlog.available_permits(), 1);
    }
    async fn refresh(&self, destinations: &mut Destinations, denied: &NetLocation) {
        let expiry = expiry(destinations, denied);
        self.check_slot();
        tokio::time::advance(CONNECTION_TIMEOUT - STEP).await;
        self.send(destinations, denied);
        assert!(destinations.next_open(0, &self.limits).is_none());
        assert!(
            matches!(&destinations.active[denied],DestinationEntry::Rejected{expiry:key,..} if *key==expiry)
        );
        assert_eq!(destinations.active.len(), 1);
        self.check_slot();
        tokio::time::advance(2 * STEP).await;
        assert!(futures::poll!(std::pin::pin!(destinations.expire_rejected())).is_pending());
    }
    fn sibling(&self, destinations: &mut Destinations) -> (NetLocation, Arc<FlushState>) {
        let sibling_addr = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
        let sibling = NetLocation::from_ip_addr(sibling_addr.ip(), sibling_addr.port());
        let healthy = Arc::new(FlushState::default());
        healthy.mode.store(1, Ordering::Release);
        let entry = self.connect_sibling(sibling_addr, &healthy);
        destinations.active.insert(sibling.clone(), entry);
        assert_eq!(self.limits.total.available_permits(), 0);
        (sibling, healthy)
    }
    fn connect_sibling(
        &self,
        sibling_addr: SocketAddr,
        healthy: &Arc<FlushState>,
    ) -> DestinationEntry {
        let (write_tx, write_rx) = mpsc::channel(1);
        let endpoints = Endpoints::new(self.source.peer, sibling_addr);
        let stream = Box::new(StalledFlush(healthy.clone()));
        let permit = self.limits.total.acquire(1).unwrap();
        let task = destination_task(
            endpoints,
            stream,
            write_rx,
            self.tasks.responses.clone(),
            permit,
        );
        let handle = self.tasks.tracker.spawn(task);
        DestinationEntry::Forwarding(ForwardingDestination { write_tx, handle })
    }

    async fn check_sibling(&mut self, destinations: &mut Destinations, denied: &NetLocation) {
        let (sibling, healthy) = self.sibling(destinations);
        expire(destinations, denied).await;
        assert_eq!(self.limits.total.available_permits(), 1);
        assert_eq!(self.tasks.tracker.len(), 1);
        self.send(destinations, &sibling);
        tokio::time::timeout(STEP, healthy.entered.notified())
            .await
            .unwrap();
        assert_eq!(self.bytes.available_permits(), 64);
        assert!(matches!(
            self.response_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
    async fn close(self, destinations: Destinations) {
        let Self { limits, tasks, .. } = self;
        assert_eq!(limits.total.available_permits(), 0);
        assert_eq!(tasks.tracker.len(), 1);
        drop(destinations);
        tasks.tracker.close();
        tokio::time::timeout(STEP, tasks.tracker.wait())
            .await
            .unwrap();
        assert_eq!(limits.total.available_permits(), 2);
    }
}
fn expiry(destinations: &Destinations, denied: &NetLocation) -> delay_queue::Key {
    let DestinationEntry::Rejected { expiry, .. } = &destinations.active[denied] else {
        panic!("expected a rejected destination")
    };
    *expiry
}
async fn expire(destinations: &mut Destinations, denied: &NetLocation) {
    tokio::time::advance(CONNECTION_TIMEOUT - 3 * STEP).await;
    assert!(futures::poll!(std::pin::pin!(destinations.expire_rejected())).is_pending());
    tokio::time::advance(STEP).await;
    assert_eq!(
        futures::poll!(std::pin::pin!(destinations.expire_rejected())),
        Poll::Ready(Some(denied.clone()))
    );
    assert!(!destinations.active.contains_key(denied));
}
#[tokio::test(start_paused = true)]
async fn rejected_packet_destination_retains_only_its_slot_until_refreshed_expiry() {
    let denied_origin = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    denied_origin.set_nonblocking(true).unwrap();
    let denied_addr = denied_origin.local_addr().unwrap();
    let denied = NetLocation::from_ip_addr(denied_addr.ip(), denied_addr.port());
    let mut fixture = Fixture::new(strict_route(denied_addr));
    let mut destinations = Destinations::default();
    fixture.reject(&mut destinations, &denied).await;
    fixture.refresh(&mut destinations, &denied).await;
    fixture.check_sibling(&mut destinations, &denied).await;
    assert_eq!(
        denied_origin.recv_from(&mut [0; 32]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    fixture.reject(&mut destinations, &denied).await;
    fixture.close(destinations).await;
}
