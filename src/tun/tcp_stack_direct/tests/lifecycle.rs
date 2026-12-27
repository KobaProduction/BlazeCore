use super::*;
use smoltcp::iface::PollResult;
struct Harness {
    peer: UnixDatagram,
    _tun: UnixDatagram,
    device: DirectDevice<UnixPacketIo>,
    iface: Interface,
    flows: TcpFlows,
    accepted: mpsc::UnboundedSender<NewTcpConnection>,
    rx: mpsc::UnboundedReceiver<NewTcpConnection>,
}
impl Harness {
    fn new(start: SmolInstant, capacity: Option<usize>) -> Self {
        let (peer, tun) = Self::pair(capacity);
        let (device, iface) = Self::network(&tun, start);
        let (accepted, rx) = mpsc::unbounded_channel();
        let flows = TcpFlows {
            set: SocketSet::new(vec![]),
            sockets: HashMap::new(),
            active: HashMap::new(),
        };
        Self {
            peer,
            _tun: tun,
            device,
            iface,
            flows,
            accepted,
            rx,
        }
    }
    fn pair(capacity: Option<usize>) -> (UnixDatagram, UnixDatagram) {
        let (peer, tun) = UnixDatagram::pair().unwrap();
        if let Some(size) = capacity {
            socket2::SockRef::from(&peer)
                .set_recv_buffer_size(size)
                .unwrap();
        }
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        (peer, tun)
    }
    fn network(tun: &UnixDatagram, start: SmolInstant) -> (DirectDevice<UnixPacketIo>, Interface) {
        let mut device = DirectDevice::new(tun.as_raw_fd(), 1500, false);
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            start,
        );
        let cidr = IpCidr::new(IpAddress::v4(1, 1, 1, 1), 0);
        iface.update_ip_addrs(|addresses| addresses.push(cidr).unwrap());
        (device, iface)
    }
    fn listen(&mut self) -> SocketHandle {
        let src = "10.0.0.2:10001".parse().unwrap();
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let wake = Wake::new().unwrap().0;
        let incoming = create_tcp_connection(src, dst, &mut self.flows.set, &wake, 4096).unwrap();
        let handle = incoming.handle;
        let entry = SocketInfo {
            _permit: None,
            control: incoming.control,
            src_addr: src,
            dst_addr: dst,
            pending: Some(incoming.connection),
        };
        self.flows.sockets.insert(handle, entry);
        self.flows.active.insert((src, dst), handle);
        handle
    }
    fn pump(&mut self, handle: SocketHandle, now: SmolInstant) {
        let socket = self.flows.set.get_mut::<TcpSocket>(handle);
        self.flows
            .sockets
            .get_mut(&handle)
            .unwrap()
            .pump(handle, socket, &self.accepted, now);
    }
    fn poll(&mut self, handle: SocketHandle, now: SmolInstant) {
        self.iface.poll(now, &mut self.device, &mut self.flows.set);
        self.pump(handle, now);
    }
    fn socket(&mut self, handle: SocketHandle) -> &mut TcpSocket<'static> {
        self.flows.set.get_mut::<TcpSocket>(handle)
    }
    fn syn_ack(&self) -> smoltcp::wire::TcpSeqNumber {
        let mut buffer = [0; 1500];
        let n = self.peer.recv(&mut buffer).unwrap();
        let ip = Ipv4Packet::new_checked(&buffer[..n]).unwrap();
        let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
        syn_ack.seq_number()
    }
    fn handshake(&mut self, handle: SocketHandle, start: SmolInstant, complete: bool) {
        let syn = super::handshake::startup_syn();
        self.device
            .store_packet(PacketBuffer::copy_from_slice(&syn));
        self.poll(handle, start);
        assert!(self.rx.is_empty());
        assert_eq!(
            self.socket(handle).timeout(),
            Some(smoltcp::time::Duration::from_secs(30))
        );
        let seq = self.syn_ack();
        if complete {
            self.acknowledge(seq);
            self.poll(handle, start);
        }
    }

    fn acknowledge(&mut self, seq: smoltcp::wire::TcpSeqNumber) {
        let mut ack = Vec::new();
        etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
            .tcp(10001, 443, 102, 4096)
            .ack((seq + 1).0 as u32)
            .write(&mut ack, b"")
            .unwrap();
        self.device
            .store_packet(PacketBuffer::copy_from_slice(&ack));
    }
    fn reconcile(&mut self) -> bool {
        let flows = &mut self.flows;
        reconcile_sockets(&mut flows.sockets, &mut flows.set, &mut flows.active)
    }
    fn ingress(&mut self, ack: Option<u32>, fin: bool) {
        let bytes = packet(ack, fin);
        self.device
            .store_packet(PacketBuffer::copy_from_slice(&bytes));
        self.iface.poll_ingress_single(
            SmolInstant::from_millis(1),
            &mut self.device,
            &mut self.flows.set,
        );
    }
    fn egress(&mut self, millis: i64) -> PollResult {
        self.iface.poll_egress(
            SmolInstant::from_millis(millis),
            &mut self.device,
            &mut self.flows.set,
        )
    }
    fn begin_close(&mut self, handle: SocketHandle, control: &Arc<TcpConnectionControl>) -> u32 {
        self.ingress(None, false);
        self.egress(1);
        let acknowledgement = (self.syn_ack().0 as u32).wrapping_add(1);
        self.ingress(Some(acknowledgement), false);
        self.pump(handle, SmolInstant::from_millis(1));
        let connection = self.rx.try_recv().unwrap();
        self.socket(handle).close();
        control.set_send_state(TcpSocketState::Closing);
        drop(connection);
        stack::pump_tcp(handle, self.socket(handle), control, stack_now());
        assert_eq!(self.socket(handle).state(), TcpState::FinWait1);
        assert!(!self.reconcile());
        acknowledgement
    }
    fn add_outbound(&mut self, port: u16) -> SocketHandle {
        let dst_addr: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let src_addr = SocketAddr::from(([1, 1, 1, 1], port));
        let mut socket = TcpSocket::new(
            TcpSocketBuffer::new(vec![0; 1024]),
            TcpSocketBuffer::new(vec![0; 1024]),
        );
        socket
            .connect(self.iface.context(), dst_addr, src_addr)
            .unwrap();
        let handle = self.flows.set.add(socket);
        let info = SocketInfo {
            _permit: None,
            control: Arc::new(TcpConnectionControl::new(1024, 1024)),
            src_addr,
            dst_addr,
            pending: None,
        };
        self.flows.sockets.insert(handle, info);
        self.flows.active.insert((src_addr, dst_addr), handle);
        handle
    }
}
fn packet(ack: Option<u32>, fin: bool) -> Vec<u8> {
    let mut builder = etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64).tcp(
        10001,
        443,
        if ack.is_some() { 102 } else { 101 },
        4096,
    );
    builder = if let Some(ack) = ack {
        builder.ack(ack)
    } else {
        builder.syn()
    };
    if fin {
        builder = builder.fin();
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, b"").unwrap();
    packet
}
pub(super) fn check_timeout(complete: bool) {
    let start = SmolInstant::from_secs(1);
    let mut stack = Harness::new(start, None);
    let handle = stack.listen();
    stack.handshake(handle, start, complete);
    let flow = stack.rx.try_recv().ok();
    assert_eq!(flow.is_some(), complete);
    let after_handshake_deadline = start + smoltcp::time::Duration::from_secs(31);
    stack.poll(handle, after_handshake_deadline);
    let socket = stack.socket(handle);
    assert_eq!(
        socket.state(),
        if complete {
            TcpState::Established
        } else {
            TcpState::Closed
        }
    );
    assert!(stack.rx.is_empty(), "published twice");
}
pub(super) fn check_time_wait() {
    let mut stack = Harness::new(SmolInstant::from_millis(0), None);
    let handle = stack.listen();
    let control = stack.flows.sockets[&handle].control.clone();
    let acknowledgement = stack.begin_close(handle, &control);
    stack.egress(1);
    stack.ingress(Some(acknowledgement.wrapping_add(1)), true);
    assert_eq!(stack.socket(handle).state(), TcpState::TimeWait);
    stack.egress(1);
    assert_eq!(stack.egress(60_001), PollResult::None);
    assert!(!stack.reconcile());
    assert!(stack.flows.sockets.is_empty());
    assert!(stack.flows.active.is_empty());
    assert_eq!(control.recv_state(), TcpSocketState::Closed);
    assert_eq!(control.send_state(), TcpSocketState::Closed);
}

pub(super) fn check_reset() {
    // A full sweep must fit before reads start, including on macOS's smaller default queue.
    let mut stack = Harness::new(stack_now(), Some(256 * 1024));
    let mut last = None;
    for port in 10000..10070 {
        last = Some(stack.add_outbound(port));
    }
    let handle = last.unwrap();
    stack.socket(handle).abort();
    stack.reconcile();
    assert_eq!(stack.flows.sockets.len(), 70);
    stack
        .iface
        .poll_egress(stack_now(), &mut stack.device, &mut stack.flows.set);
    check_sweep(&stack.peer);
    stack.reconcile();
    assert_eq!(stack.flows.sockets.len(), 69);
    assert!(!stack.flows.sockets.contains_key(&handle));
}
fn check_sweep(peer: &UnixDatagram) {
    let mut reset = false;
    let mut data = [0; 1500];
    for index in 0..70 {
        let length = peer
            .recv(&mut data)
            .unwrap_or_else(|error| panic!("missing egress packet {index} of 70: {error}"));
        let ip = Ipv4Packet::new_checked(&data[..length]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        if tcp.src_port() == 10069 {
            reset = tcp.rst();
        }
    }
    assert!(reset);
}
