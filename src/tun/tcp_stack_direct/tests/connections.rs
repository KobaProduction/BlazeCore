use super::*;
use tokio::io::AsyncReadExt;
pub(super) fn burst(peer: &UnixDatagram) {
    let mut buf = [0; 1500];
    for port in 10000..10300 {
        connect(peer, port, &mut buf);
    }
}
fn connect(peer: &UnixDatagram, port: u16, buf: &mut [u8]) {
    let builder =
        etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64).tcp(port, 443, 101, 4096);
    let mut syn = Vec::new();
    builder.syn().write(&mut syn, b"").unwrap();
    peer.send(&syn).unwrap();
    let acknowledgement = acknowledge(peer, port, buf);
    let mut ack = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(port, 443, 102, 4096)
        .ack(acknowledgement)
        .write(&mut ack, b"")
        .unwrap();
    peer.send(&ack).unwrap();
}
fn acknowledge(peer: &UnixDatagram, port: u16, buf: &mut [u8]) -> u32 {
    loop {
        let n = peer.recv(buf).unwrap();
        let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(!tcp.rst(), "burst connection was reset");
        if tcp.dst_port() == port && tcp.syn() && tcp.ack() {
            break (tcp.seq_number().0 as u32).wrapping_add(1);
        }
    }
}
fn packet(sequence: u32, acknowledgment: Option<u32>, payload: &[u8]) -> Vec<u8> {
    let builder = etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(10001, 443, sequence, 4096);
    let builder = match acknowledgment {
        Some(ack) => builder.ack(ack),
        None => builder.syn(),
    };
    let mut bytes = Vec::new();
    builder.write(&mut bytes, payload).unwrap();
    bytes
}
pub(super) fn send_payload(peer: &UnixDatagram) {
    let mut buf = [0; 1500];
    peer.send(&packet(101, None, b"")).unwrap();
    let n = peer.recv(&mut buf).unwrap();
    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
    let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(syn_ack.syn() && syn_ack.ack());
    let acknowledgment = (syn_ack.seq_number().0 as u32).wrapping_add(1);
    peer.send(&packet(102, Some(acknowledgment), b"x")).unwrap();
}
pub(super) async fn abandon(mut incoming: NewTcpConnection) {
    tokio::time::timeout(
        Duration::from_secs(1),
        incoming.connection.read_exact(&mut [0]),
    )
    .await
    .unwrap()
    .unwrap();
    drop(incoming);
}
pub(super) fn check_reopened(peer: &UnixDatagram) {
    let mut buf = [0; 1500];
    loop {
        let n = peer
            .recv(&mut buf)
            .expect("abandoned connection did not send a reset");
        let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        if tcp.rst() {
            assert!(!tcp.fin());
            break;
        }
    }
    peer.send(&packet(1001, None, b"")).unwrap();
    let n = peer.recv(&mut buf).unwrap();
    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
    let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(syn_ack.syn() && syn_ack.ack());
    assert_eq!(syn_ack.ack_number().0 as u32, 1002);
}
pub(super) fn dropped_receiver(peer: &UnixDatagram) {
    peer.send(&packet(101, None, b"")).unwrap();
    let mut buffer = [0; 1500];
    let n = peer.recv(&mut buffer).unwrap();
    let ip = Ipv4Packet::new_checked(&buffer[..n]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    peer.send(&packet(102, Some((tcp.seq_number() + 1).0 as u32), b"x"))
        .unwrap();
    loop {
        let n = peer.recv(&mut buffer).unwrap();
        let ip = Ipv4Packet::new_checked(&buffer[..n]).unwrap();
        if TcpPacket::new_checked(ip.payload()).unwrap().rst() {
            break;
        }
    }
}
pub(super) fn check_mapped(source: std::net::Ipv6Addr, target: std::net::Ipv6Addr, tcp: bool) {
    let builder = etherparse::PacketBuilder::ipv6(source.octets(), target.octets(), 64);
    let mut packet = Vec::new();
    if tcp {
        builder
            .tcp(10001, 443, 101, 4096)
            .syn()
            .write(&mut packet, b"")
            .unwrap();
    } else {
        builder.udp(10001, 443).write(&mut packet, b"").unwrap();
    }
    assert_eq!(
        should_filter_packet(&packet),
        source.to_ipv4_mapped().is_some() || target.to_ipv4_mapped().is_some()
    );
}
