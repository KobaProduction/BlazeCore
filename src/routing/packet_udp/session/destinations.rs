use super::*;

#[derive(Clone, Copy)]
pub(super) struct Source {
    pub(super) peer: SocketAddr,
    pub(super) per_session: Option<usize>,
}
pub(super) struct Opening {
    destination: NetLocation,
    prepared: DatagramTarget,
    first: SessionPacket,
    permit: BudgetPermit,
}

type Probe = (NetLocation, DatagramTarget, HostnameReceiver);

impl Destinations {
    pub(super) fn reset_pending(&mut self) {
        self.waiting.clear();
        self.pending.clear();
        self.rejected_expiry = None;
        self.active
            .retain(|_, entry| matches!(entry, DestinationEntry::Forwarding(_)));
    }

    /// Route to an existing destination or queue its packets for setup.
    pub(super) fn route_packet(
        &mut self,
        source: Source,
        destination: NetLocation,
        packet: SessionPacket,
        datagrams: &DatagramCapability<'_>,
    ) -> Option<Probe> {
        if let Some(pending) = self.pending.get_mut(&destination) {
            pending.push(packet);
            return None;
        }
        match self.active_destination(&destination) {
            Activity::Forward => {
                send_to_destination(&mut self.active, source.peer, &destination, packet.packet);
                None
            }
            Activity::Vacant
                if PACKET.permits_destination(self.active.len(), source.per_session) =>
            {
                self.prepare(source.peer, destination, packet, datagrams)
            }
            _ => None,
        }
    }
    fn active_destination(&mut self, destination: &NetLocation) -> Activity {
        match self.active.get(destination) {
            Some(DestinationEntry::Forwarding(entry)) if !entry.handle.is_finished() => {
                Activity::Forward
            }
            Some(DestinationEntry::Rejected { expiry, .. })
                if refresh_rejected_expiry(self.rejected_expiry.as_mut().unwrap(), expiry) =>
            {
                Activity::Reject
            }
            None => Activity::Vacant,
            _ => {
                self.active.remove(destination);
                Activity::Vacant
            }
        }
    }
    fn prepare(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        packet: SessionPacket,
        datagrams: &DatagramCapability<'_>,
    ) -> Option<Probe> {
        let prepared=datagrams.prepare_association(destination.clone(),&packet.packet.payload)
.inspect_err(|error| {
    debug!("[TunUdpSession {peer_addr}] Cannot prepare UDP destination {destination}: {error}");
}).ok()?;
        self.queue(destination, packet, prepared)
    }

    fn queue(
        &mut self,
        destination: NetLocation,
        packet: SessionPacket,
        mut prepared: DatagramTarget,
    ) -> Option<Probe> {
        let (quic, hostname) = quic_startup::start(&mut prepared).unzip();
        self.pending.insert(
            destination.clone(),
            PendingDestination {
                packets: VecDeque::from([packet]),
                quic,
            },
        );
        if let Some(hostname) = hostname {
            return Some((destination, prepared, hostname));
        }
        self.waiting.push_back((destination, prepared));
        None
    }

    pub(super) fn finish_probe(&mut self, destination: NetLocation, prepared: DatagramTarget) {
        self.pending.get_mut(&destination).unwrap().quic = None;
        self.waiting.push_back((destination, prepared));
    }

    pub(super) fn next_open(
        &mut self,
        opening: usize,
        limits: &DestinationLimits,
    ) -> Option<Opening> {
        let permit = self.reserve(opening, limits)?;
        let (destination, prepared) = self.waiting.pop_front().unwrap();
        let first = self
            .pending
            .get_mut(&destination)
            .unwrap()
            .packets
            .pop_front()
            .unwrap();
        Some(Opening {
            destination,
            prepared,
            first,
            permit,
        })
    }
    fn reserve(&mut self, opening: usize, limits: &DestinationLimits) -> Option<BudgetPermit> {
        if self.waiting.is_empty() {
            return None;
        }
        if !PACKET.permits_destination(self.active.len(), limits.per_session) {
            self.discard_waiting();
            return None;
        }
        let permit =
            admit_packet_destination(self.active.len() + opening, limits.per_session, || {
                limits.total.acquire(1)
            });
        // An in-flight open for this source can still free a destination slot.
        if permit.is_none() && opening == 0 {
            self.discard_waiting();
        }
        permit
    }

    fn discard_waiting(&mut self) {
        for (destination, _) in self.waiting.drain(..) {
            self.pending.remove(&destination);
        }
    }

    pub(super) fn finish_open(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        entry: Option<OpenedDestination>,
    ) {
        let pending = self.pending.remove(&destination).unwrap();
        match entry {
            Some(OpenedDestination::Forwarding(entry)) => {
                self.forward_pending(peer_addr, destination, entry, pending);
            }
            Some(OpenedDestination::Rejected(permit)) => self.reject(destination, permit),
            None => {}
        }
    }
    fn reject(&mut self, destination: NetLocation, permit: BudgetPermit) {
        let expiry = self
            .rejected_expiry
            .get_or_insert_default()
            .insert(destination.clone(), CONNECTION_TIMEOUT);
        self.active.insert(
            destination,
            DestinationEntry::Rejected {
                expiry,
                _permit: permit,
            },
        );
    }
    fn forward_pending(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        entry: ForwardingDestination,
        pending: PendingDestination,
    ) {
        self.active
            .insert(destination.clone(), DestinationEntry::Forwarding(entry));
        for packet in pending.packets {
            if !send_to_destination(&mut self.active, peer_addr, &destination, packet.packet) {
                break;
            }
        }
    }

    pub(super) async fn expire_rejected(&mut self) -> Option<NetLocation> {
        let destination = self.rejected_expiry.as_mut()?.next().await?.into_inner();
        self.active.remove(&destination);
        Some(destination)
    }
}

fn refresh_rejected_expiry(queue: &mut DelayQueue<NetLocation>, key: &delay_queue::Key) -> bool {
    if queue.deadline(key) <= Instant::now() {
        queue.remove(key);
        return false;
    }
    queue.reset(key, CONNECTION_TIMEOUT);
    true
}

// A full destination queue must not block forwarding for other destinations.
fn send_to_destination(
    destinations: &mut HashMap<NetLocation, DestinationEntry>,
    peer_addr: SocketAddr,
    dest: &NetLocation,
    packet: QueuedPacket,
) -> bool {
    let DestinationEntry::Forwarding(entry) = destinations.get(dest).unwrap() else {
        unreachable!("only forwarding destinations have a write queue");
    };
    match entry.write_tx.try_send(packet) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!(
                "[TunUdpSession {peer_addr}] Destination queue full for {dest}, dropping packet"
            );
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!("[TunUdpSession {peer_addr}] Destination task for {dest} died on send");
            destinations.remove(dest);
            return false;
        }
    }
    true
}

pub(super) async fn open_udp_destination(
    peer_addr: SocketAddr,
    opening: Opening,
    datagrams: &DatagramCapability<'_>,
    tasks: &DestinationTasks,
) -> (NetLocation, Option<OpenedDestination>) {
    let destination = opening.destination;
    let setup = connect(datagrams, opening.prepared, peer_addr).await;
    let setup = match setup {
        Ok(setup) => setup,
        Err(error) => {
            debug!("[TunUdpSession {peer_addr}] Failed to connect to {destination}: {error}");
            return (destination, None);
        }
    };
    let source = destination.to_socket_addr_nonblocking().unwrap();
    let endpoints = Endpoints::new(peer_addr, source);
    let entry = start(tasks, endpoints, setup, opening.first, opening.permit);
    (destination, Some(entry))
}
fn start(
    tasks: &DestinationTasks,
    endpoints: Endpoints,
    setup: crate::routing::ingress::UdpSetup,
    first: SessionPacket,
    permit: BudgetPermit,
) -> OpenedDestination {
    if setup.disposition == Disposition::Rejected {
        return OpenedDestination::Rejected(permit);
    }
    spawn(tasks, endpoints, setup.stream, first, permit)
}

async fn connect(
    datagrams: &DatagramCapability<'_>,
    prepared: DatagramTarget,
    peer_addr: SocketAddr,
) -> io::Result<crate::routing::ingress::UdpSetup> {
    let attempt = prepared.attempt();
    tokio::time::timeout(
        WRITE_TIMEOUT,
        datagrams.connect(prepared, false, Some(peer_addr)),
    )
    .await
    .unwrap_or_else(|_| {
        attempt.fail(io::ErrorKind::TimedOut);
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP setup timed out",
        ))
    })
}

fn spawn(
    tasks: &DestinationTasks,
    endpoints: Endpoints,
    stream: Box<dyn AsyncMessageStream>,
    first: SessionPacket,
    permit: BudgetPermit,
) -> OpenedDestination {
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    // Queue the initial packet before making the destination visible to the session.
    assert!(write_tx.try_send(first.packet).is_ok());
    let task = destination_task(endpoints, stream, write_rx, tasks.responses.clone(), permit);
    let peer = crate::wireguard::flow_peer();
    let handle = tasks.tracker.spawn(crate::wireguard::with_peer(peer, task));
    debug!(
        "[TunUdpSession {}] Created destination task for {}",
        endpoints.peer, endpoints.source
    );
    OpenedDestination::Forwarding(ForwardingDestination { write_tx, handle })
}

enum Activity {
    Vacant,
    Forward,
    Reject,
}
impl PendingDestination {
    fn push(&mut self, packet: SessionPacket) {
        quic_startup::observe(
            &mut self.quic,
            &packet.packet.payload,
            self.packets.len() + 1,
        );
        self.packets.push_back(packet);
    }
}
