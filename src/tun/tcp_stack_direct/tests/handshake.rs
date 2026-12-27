use super::*;
use tokio::io::AsyncReadExt;
pub(super) fn startup_syn() -> Vec<u8> {
    let mut syn = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(10001, 443, 101, 4096)
        .syn()
        .write(&mut syn, &[])
        .unwrap();
    syn
}
pub(super) async fn write_error(
    mut stack: TcpStackDirect,
    peer: &UnixDatagram,
    syn: &[u8],
    startup: bool,
) -> io::Error {
    tokio::time::timeout(Duration::from_secs(5), async {
        if startup {
            stack.ready().await.unwrap_err()
        } else {
            stack.ready().await.unwrap();
            peer.send(syn).unwrap();
            stack.finished().await.unwrap_err()
        }
    })
    .await
    .unwrap()
}
pub(super) fn endpoints(ipv6: bool) -> (SocketAddr, SocketAddr) {
    if ipv6 {
        (
            "[fd00::2]:10001".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        )
    } else {
        (
            "10.0.0.2:10001".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        )
    }
}
struct Handshake {
    source: SocketAddr,
    target: SocketAddr,
    framed: bool,
}
impl Handshake {
    fn packet(&self, ack: Option<u32>) -> Vec<u8> {
        let builder = match (self.source.ip(), self.target.ip()) {
            (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
                etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            }
            (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
                etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
            }
            _ => unreachable!(),
        }
        .tcp(10001, 443, if ack.is_some() { 102 } else { 101 }, 4096);
        let mut bytes = self.header();
        match ack {
            Some(ack) => builder
                .ack(ack)
                .fin()
                .write(&mut bytes, b"first data")
                .unwrap(),
            None => builder.syn().write(&mut bytes, b"").unwrap(),
        }
        bytes
    }
    fn header(&self) -> Vec<u8> {
        let ipv6 = self.source.is_ipv6();
        if self.framed {
            packet_header(if ipv6 { 0x60 } else { 0x45 })
                .unwrap()
                .to_vec()
        } else {
            Vec::new()
        }
    }
    fn syn_ack(&self, peer: &UnixDatagram) -> u32 {
        let source = self.source;
        let target = self.target;
        let mut buffer = [0; 1500];
        let length = peer.recv(&mut buffer).unwrap();
        let bytes = &buffer[if self.framed { 4 } else { 0 }..length];
        let payload = self.payload(bytes);
        let tcp = TcpPacket::new_checked(payload).unwrap();
        assert!(tcp.verify_checksum(&target.ip().into(), &source.ip().into()));
        assert!(tcp.syn() && tcp.ack() && !tcp.rst());
        assert_eq!(tcp.ack_number().0, 102);
        (tcp.seq_number() + 1).0 as u32
    }
    fn payload<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let source = self.source;
        if source.is_ipv6() {
            let ip = Ipv6Packet::new_checked(bytes).unwrap();
            assert_eq!(std::net::IpAddr::V6(ip.dst_addr()), source.ip());
            &bytes[40..]
        } else {
            let ip = Ipv4Packet::new_checked(bytes).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(std::net::IpAddr::V4(ip.dst_addr()), source.ip());
            &bytes[ip.header_len() as usize..]
        }
    }
}
pub(super) async fn check_queued((source, target): (SocketAddr, SocketAddr), framed: bool) {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let handshake = Handshake {
        source,
        target,
        framed,
    };
    peer.send(&handshake.packet(None)).unwrap();
    peer.send(&handshake.packet(None)).unwrap();
    let config = TunServerConfig::new().packet_information(framed);
    let mut stack = TcpStackDirect::with_config(tun.into(), config).unwrap();
    let ack = handshake.syn_ack(&peer);
    assert!(
        stack.tcp_rx.as_ref().unwrap().is_empty(),
        "routing must wait for the handshake"
    );
    peer.send(&handshake.packet(Some(ack))).unwrap();
    check_data(stack.take_tcp_rx().unwrap(), target).await;
}
async fn check_data(mut rx: mpsc::UnboundedReceiver<NewTcpConnection>, target: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut flow = rx.recv().await.unwrap();
        assert_eq!(flow.remote_addr, target);
        let mut bytes = Vec::new();
        flow.connection.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"first data");
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    })
    .await
    .unwrap();
}

fn single_slot(tun: UnixDatagram) -> (TcpStackDirect, Admission) {
    let mut config = TunServerConfig::new();
    config.resource_limits.max_tcp_connections = Some(1);
    let admission = Arc::new(tokio::sync::Semaphore::new(1));
    let stack =
        TcpStackDirect::with_offload(tun.into(), config, false, Some(admission.clone())).unwrap();
    (stack, admission)
}
fn send_reset(peer: &UnixDatagram) {
    for (port, sequence, reset) in [(10001, 101, false), (10001, 102, true), (10002, 501, false)] {
        let builder = etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
            .tcp(port, 443, sequence, 4096);
        let mut packet = Vec::new();
        if reset { builder.rst() } else { builder.syn() }
            .write(&mut packet, b"")
            .unwrap();
        peer.send(&packet).unwrap();
    }
}
fn send_second(peer: &UnixDatagram) {
    let mut reply = [0; 1500];
    let n = peer.recv(&mut reply).unwrap();
    let ip = Ipv4Packet::new_checked(&reply[..n]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    assert_eq!(tcp.dst_port(), 10002);
    assert_eq!(tcp.ack_number().0, 502);
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(10002, 443, 502, 4096)
        .ack((tcp.seq_number() + 1).0 as u32)
        .write(&mut packet, b"second peer")
        .unwrap();
    peer.send(&packet).unwrap();
}
pub(super) async fn check_reset() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    send_reset(&peer);
    let (mut stack, admission) = single_slot(tun);
    let mut rx = stack.take_tcp_rx().unwrap();
    send_second(&peer);
    let mut second = rx.recv().await.unwrap();
    let mut received = [0; 11];
    second.connection.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"second peer");
    assert_eq!(admission.available_permits(), 0);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(stack);
    assert_eq!(admission.available_permits(), 1);
}
fn send_syn(peer: &UnixDatagram, source: Ipv4Address, target: Ipv4Address, malformed: u16) {
    let mut packet = vec![0; 44];
    let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
    smoltcp::wire::Ipv4Repr {
        src_addr: source,
        dst_addr: target,
        next_header: IpProtocol::Tcp,
        payload_len: 24,
        hop_limit: 64,
    }
    .emit(&mut ip, &Default::default());
    write_tcp(ip.payload_mut(), source, target, malformed);
    if malformed == 4 {
        ip.set_more_frags(true);
        ip.fill_checksum();
    }
    peer.send(&packet).unwrap();
}
fn write_tcp(payload: &mut [u8], source: Ipv4Address, target: Ipv4Address, malformed: u16) {
    let mut tcp = TcpPacket::new_unchecked(payload);
    tcp.set_header_len(24);
    tcp.set_src_port(if malformed == 2 { 0 } else { 10001 + malformed });
    tcp.set_dst_port(443);
    tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(101));
    tcp.set_syn(true);
    tcp.set_fin(malformed == 0);
    tcp.set_rst(malformed == 1);
    tcp.set_window_len(4096);
    if malformed == 3 {
        tcp.options_mut().copy_from_slice(&[2, 1, 0, 0]);
    }
    tcp.fill_checksum(&source.into(), &target.into());
}
fn complete_handshake(peer: &UnixDatagram, source: Ipv4Address, target: Ipv4Address) {
    let mut buffer = [0; 1500];
    let n = peer.recv(&mut buffer).unwrap();
    let ip = Ipv4Packet::new_checked(&buffer[..n]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    assert_eq!(tcp.dst_port(), 10006);
    let mut ack = Vec::new();
    etherparse::PacketBuilder::ipv4(source.octets(), target.octets(), 64)
        .tcp(10006, 443, 102, 4096)
        .ack((tcp.seq_number() + 1).0 as u32)
        .write(&mut ack, b"")
        .unwrap();
    peer.send(&ack).unwrap();
}
pub(super) async fn malformed() {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (source, target) = send_challenges(&peer);
    let (mut stack, admission) = single_slot(tun);
    complete_handshake(&peer, source, target);
    let mut rx = stack.take_tcp_rx().unwrap();
    let _flow = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admission.available_permits(), 0);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(stack);
    assert_eq!(admission.available_permits(), 1);
}

fn send_challenges(peer: &UnixDatagram) -> (Ipv4Address, Ipv4Address) {
    let source = Ipv4Address::new(10, 0, 0, 2);
    let target = Ipv4Address::new(1, 1, 1, 1);
    for malformed in 0..6 {
        send_syn(peer, source, target, malformed);
    }
    (source, target)
}
