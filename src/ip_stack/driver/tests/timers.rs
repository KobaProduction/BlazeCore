use super::*;
use crate::ip_stack::tcp_conn::{TCP_ORPHAN_TIMEOUT, TcpSocketState, stack::tcp_poll_delay};
use smoltcp::iface::SocketHandle;
use smoltcp::time::Duration as SmolDuration;
struct Fixture {
    device: QueueDevice,
    packets: Output,
    iface: Interface,
    source: SocketAddr,
    target: SocketAddr,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}
impl Fixture {
    fn new(start: Instant) -> Self {
        let (mut device, packets) = device();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, start);
        let source: SocketAddr = "10.77.0.2:40000".parse().unwrap();
        let target: SocketAddr = "10.77.0.1:443".parse().unwrap();
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(target.ip().into(), 24)).unwrap());
        let mut socket = tcp_socket(4096);
        socket.listen(target).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Self {
            device,
            packets,
            iface,
            source,
            target,
            sockets,
            handle,
        }
    }
    fn entry(&self, control: Arc<TcpConnectionControl>) -> TcpEntry {
        let (source, target) = (self.source, self.target);
        TcpEntry {
            peer: Default::default(),
            control,
            remote: source,
            local: target,
            outbound: false,
            established: false,
            pending_connect: None,
            pending_accept: None,
        }
    }
    fn syn(&mut self, start: Instant) {
        self.device.packet = Some(tcp_segment(
            self.source,
            self.target,
            1000,
            TcpControl::Syn,
            None,
        ));
        self.poll(start);
    }
    fn poll(&mut self, instant: Instant) {
        self.iface
            .poll(instant, &mut self.device, &mut self.sockets);
    }
    fn ack(&mut self, ack: u32) {
        self.device.packet = Some(tcp_segment(
            self.source,
            self.target,
            1001,
            TcpControl::None,
            Some(ack),
        ));
    }
    fn next_ack(&mut self) -> u32 {
        let synack = self.packets.try_recv().unwrap();
        let ip = Ipv4Packet::new_checked(&*synack).unwrap();
        (TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1).0 as u32
    }
    fn pump(&mut self, entry: &mut TcpEntry, time: Instant) {
        entry.pump(
            self.handle,
            self.sockets.get_mut::<TcpSocket>(self.handle),
            time,
        );
    }
    fn shutdown(&mut self, entry: &mut TcpEntry, start: Instant) -> u32 {
        self.syn(start);
        let ack = self.next_ack();
        self.ack(ack);
        self.poll(start);
        self.pump(entry, start);
        self.sockets.get_mut::<TcpSocket>(self.handle).close();
        entry.control.set_send_state(TcpSocketState::Closing);
        ack.wrapping_add(1)
    }
    fn finish(&mut self, entry: &mut TcpEntry, abandoned: Instant, ack: u32) {
        self.pump(entry, abandoned);
        self.iface
            .poll_egress(abandoned, &mut self.device, &mut self.sockets);
        let fin = self.packets.try_recv().unwrap();
        let ip = Ipv4Packet::new_checked(&*fin).unwrap();
        assert!(TcpPacket::new_checked(ip.payload()).unwrap().fin());
        self.ack(ack);
        self.poll(abandoned);
        let socket = self.sockets.get::<TcpSocket>(self.handle);
        assert_eq!(socket.state(), State::FinWait2);
        assert_eq!(socket.keep_alive(), None);
    }
    fn check_timeouts(
        &mut self,
        mut entries: HashMap<SocketHandle, TcpEntry>,
        abandoned: Instant,
        ack: u32,
        live_peer: bool,
    ) {
        let counts = FlowCounts::default();
        let control = entries[&self.handle].control.clone();
        assert!(!reconcile_tcp(&mut entries, &mut self.sockets, &counts));
        assert_eq!(counts.tcp.load(Ordering::Relaxed), 1);
        for seconds in [1, 29, 59, 60] {
            let timestamp = abandoned + SmolDuration::from_secs(seconds);
            self.check_delay(live_peer, ack, &control, timestamp, seconds);
            self.pump(entries.get_mut(&self.handle).unwrap(), timestamp);
            self.iface
                .poll_egress(timestamp, &mut self.device, &mut self.sockets);
            assert!(!reconcile_tcp(&mut entries, &mut self.sockets, &counts));
            assert_eq!(
                counts.tcp.load(Ordering::Relaxed),
                usize::from(seconds < 60)
            );
        }
        assert!(entries.is_empty());
    }

    fn check_delay(
        &mut self,
        live_peer: bool,
        ack: u32,
        control: &TcpConnectionControl,
        timestamp: Instant,
        seconds: u64,
    ) {
        if live_peer {
            self.ack(ack);
            self.iface
                .poll_ingress_single(timestamp, &mut self.device, &mut self.sockets);
        }
        assert_eq!(
            tcp_poll_delay(timestamp, None, std::iter::once(control)),
            Some(SmolDuration::from_secs(60 - seconds)),
        );
    }
    fn complete(&mut self, entry: &mut TcpEntry, start: Instant) {
        let ack = self.next_ack();
        self.ack(ack);
        self.poll(start);
        self.pump(entry, start);
        let socket = self.sockets.get::<TcpSocket>(self.handle);
        assert!(entry.established);
        assert_eq!(socket.timeout(), Some(TCP_PEER_SILENCE_TIMEOUT));
    }
}
fn device() -> (QueueDevice, Output) {
    let (output, packets) = mpsc::channel(QUEUE_CAPACITY);
    let device = QueueDevice {
        owners: Default::default(),
        packet: None,
        output,
        probes: Arc::default(),
        mtu: 1408,
        drops: Arc::default(),
    };
    (device, packets)
}
pub(super) fn orphan(live_peer: bool) {
    let start = now();
    let mut fixture = Fixture::new(start);
    let control = Arc::new(TcpConnectionControl::new(4096, 4096));
    let connection = TcpConnection::new(control.clone(), Wake::new().unwrap().0);
    let mut entries = HashMap::from([(fixture.handle, fixture.entry(control.clone()))]);
    let entry = entries.get_mut(&fixture.handle).unwrap();
    let ack = fixture.shutdown(entry, start);
    drop(connection);
    let deadline = control.orphan_deadline().unwrap();
    let abandoned = deadline - TCP_ORPHAN_TIMEOUT;
    fixture.finish(entry, abandoned, ack);
    fixture.check_timeouts(entries, abandoned, ack, live_peer);
    assert_eq!(control.recv_state(), TcpSocketState::Closed);
}
pub(super) fn handshake(complete: bool) {
    let start = Instant::from_secs(1);
    let mut f = Fixture::new(start);
    let control = Arc::new(TcpConnectionControl::new(4096, 4096));
    let (accepted, mut accepted_rx) = mpsc::channel(1);
    let mut entry = pending_accept(&f, &accepted, control);
    f.syn(start);
    f.pump(&mut entry, start);
    let socket = f.sockets.get::<TcpSocket>(f.handle);
    assert_eq!(socket.state(), State::SynReceived);
    assert_eq!(socket.timeout(), Some(TCP_HANDSHAKE_TIMEOUT));
    empty(&mut accepted_rx);
    assert_eq!(accepted.capacity(), 0);
    check_handshake(&mut f, &mut entry, start, complete);
    let flow = accepted_rx.try_recv().ok();
    assert_eq!(flow.is_some(), complete);
    drop(entry);
    assert_eq!(accepted.capacity(), 1);
}

fn pending_accept(
    f: &Fixture,
    accepted: &mpsc::Sender<AcceptedTcp>,
    control: Arc<TcpConnectionControl>,
) -> TcpEntry {
    let mut entry = f.entry(control.clone());
    let flow = AcceptedTcp {
        peer: Default::default(),
        connection: TcpConnection::new(control, Wake::new().unwrap().0),
        source: f.source,
        target: f.target,
    };
    entry.pending_accept = Some((accepted.clone().try_reserve_owned().unwrap(), flow));
    entry
}
fn check_handshake(f: &mut Fixture, entry: &mut TcpEntry, start: Instant, complete: bool) {
    if complete {
        f.complete(entry, start);
    }
    f.poll(start + TCP_HANDSHAKE_TIMEOUT + SmolDuration::from_secs(1));
    assert_eq!(
        f.sockets.get::<TcpSocket>(f.handle).state(),
        if complete {
            State::Established
        } else {
            State::Closed
        }
    );
}
