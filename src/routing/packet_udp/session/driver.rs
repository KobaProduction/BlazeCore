use super::*;
use std::future::Future;

type Packet = (SocketAddr, SessionPacket);
type Probed = (NetLocation, DatagramTarget);
type Opened = (NetLocation, Option<OpenedDestination>);
struct Work<P, O> {
    probes: FuturesUnordered<P>,
    opens: FuturesUnordered<O>,
    cleanup: tokio::time::Interval,
}
enum Event {
    Incoming(Packet),
    Probed(Probed),
    Opened(Opened),
    Expired,
    Cleanup,
}
impl<P: Future<Output = Probed>, O: Future<Output = Opened>> Work<P, O> {
    fn new() -> Self {
        Self {
            probes: FuturesUnordered::new(),
            opens: FuturesUnordered::new(),
            cleanup: interval(PACKET.reclaim_interval),
        }
    }
    async fn next(
        &mut self,
        rx: &mut mpsc::Receiver<Packet>,
        destinations: &mut Destinations,
    ) -> Option<Event> {
        tokio::select! {
            received = rx.recv() => received.map(Event::Incoming),
            Some(result) = self.probes.next(), if !self.probes.is_empty() => Some(Event::Probed(result)),
            Some(result) = self.opens.next(), if !self.opens.is_empty() => Some(Event::Opened(result)),
            Some(_) = destinations.expire_rejected() => Some(Event::Expired),
            _ = self.cleanup.tick() => Some(Event::Cleanup),
        }
    }
    fn clear(&mut self) {
        self.probes.clear();
        self.opens.clear();
    }
}

struct Driver {
    source: Source,
    route: PacketRoute,
    destinations: Destinations,
}

impl Driver {
    fn new(peer: SocketAddr, per_session: Option<usize>, route: PacketRoute) -> Self {
        Self {
            source: Source { peer, per_session },
            route,
            destinations: Destinations::default(),
        }
    }
    fn accept(&mut self, event: Event) -> Option<(NetLocation, DatagramTarget, HostnameReceiver)> {
        let peer = self.source.peer;
        match event {
            Event::Incoming((address, packet)) => {
                let dest = NetLocation::from_ip_addr(address.ip(), address.port());
                return self.destinations.route_packet(
                    self.source,
                    dest,
                    packet,
                    &self.route.datagrams(),
                );
            }
            Event::Opened((key, entry)) => self.destinations.finish_open(peer, key, entry),
            Event::Probed((key, target)) => self.destinations.finish_probe(key, target),
            Event::Expired => {}
            Event::Cleanup => self.destinations.active.retain(|_, entry| match entry {
                DestinationEntry::Forwarding(entry) => !entry.handle.is_finished(),
                DestinationEntry::Rejected { .. } => true,
            }),
        }
        None
    }
    fn refresh(&mut self, event: &Event) -> bool {
        if !matches!(event, Event::Incoming(_)) || !self.route.refresh() {
            return false;
        }
        // Prepared datagrams and negative decisions are generation-specific.
        // Established destinations remain until their own flow is cancelled.
        self.destinations.reset_pending();
        true
    }
    fn opening(&mut self, count: usize, limits: &DestinationLimits) -> Option<Opening> {
        if count >= MAX_OPENING_DESTINATIONS {
            return None;
        }
        self.destinations.next_open(count, limits)
    }
}

/// Session task - handles UDP traffic for one local (app) address.
///
/// Routes outbound packets to per-destination tasks and lets those tasks
/// forward responses directly to the TUN manager. The select loop is fully
/// event-driven with no polling.
pub(super) async fn session_task(
    peer: SocketAddr,
    mut rx: mpsc::Receiver<Packet>,
    tasks: DestinationTasks,
    route: PacketRoute,
    limits: DestinationLimits,
) {
    debug!("[TunUdpSession {peer}] Starting");
    let mut driver = Driver::new(peer, limits.per_session, route);
    let mut work = Work::new();
    while let Some(event) = work.next(&mut rx, &mut driver.destinations).await {
        if driver.refresh(&event) {
            work.clear();
        }
        if let Some((key, target, hostname)) = driver.accept(event) {
            work.probes.push(probe_destination(key, target, hostname));
        }
        if let Some(opening) = driver.opening(work.opens.len(), &limits) {
            work.opens
                .push(open(peer, opening, driver.route.clone(), &tasks));
        }
    }
    debug!("[TunUdpSession {peer}] Stopping");
}

async fn open(
    peer: SocketAddr,
    opening: Opening,
    snapshot: PacketRoute,
    tasks: &DestinationTasks,
) -> Opened {
    open_udp_destination(peer, opening, &snapshot.datagrams(), tasks).await
}

async fn probe_destination(
    destination: NetLocation,
    mut prepared: DatagramTarget,
    hostname: HostnameReceiver,
) -> (NetLocation, DatagramTarget) {
    quic_startup::apply_hostname(&mut prepared, hostname).await;
    (destination, prepared)
}
