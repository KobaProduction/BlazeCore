use super::*;
pub(super) fn check_disabled(tcp: bool) {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut stack = TcpStackDirect::with_config(
        tun.into(),
        TunServerConfig::new().tcp_enabled(!tcp).udp_enabled(tcp),
    )
    .unwrap();
    let mut udp_rx = stack.take_udp_rx().unwrap();
    let mut tcp_rx = stack.take_tcp_rx().unwrap();
    send_disabled(&peer, tcp);
    // Two ingress replies also fence TCP egress from the preceding iteration.
    for sequence in [1, 2] {
        sentinel(&peer, sequence);
    }
    assert_empty(udp_rx.try_recv());
    assert_empty(tcp_rx.try_recv());
    assert!(stack.is_running());
}
fn assert_empty<T>(result: Result<T, mpsc::error::TryRecvError>) {
    assert!(matches!(result, Err(mpsc::error::TryRecvError::Empty)));
}
fn send_disabled(peer: &UnixDatagram, tcp: bool) {
    let builder = etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64);
    let mut packet = Vec::new();
    if tcp {
        builder
            .tcp(10001, 443, 101, 4096)
            .syn()
            .write(&mut packet, b"")
            .unwrap();
    } else {
        builder.udp(1000, 53).write(&mut packet, b"dns").unwrap();
    }
    peer.send(&packet).unwrap();
}
fn sentinel(peer: &UnixDatagram, sequence: u16) {
    use smoltcp::wire::Icmpv4Packet;
    let mut sentinel = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .icmpv4_echo_request(17, sequence)
        .write(&mut sentinel, b"processed")
        .unwrap();
    peer.send(&sentinel).unwrap();
    let mut response = [0; 1500];
    let n = peer.recv(&mut response).unwrap();
    let ip = Ipv4Packet::new_checked(&response[..n]).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmp);
    assert_eq!(
        Icmpv4Packet::new_checked(ip.payload())
            .unwrap()
            .echo_seq_no(),
        sequence
    );
}
pub(super) fn udp_burst(peer: &UnixDatagram) {
    for sequence in 0u16..128 {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
            .udp(1000, 443)
            .write(&mut packet, &sequence.to_be_bytes())
            .unwrap();
        peer.send(&packet).unwrap();
    }
    // The echo reply fences processing of the preceding UDP burst.
    sentinel(peer, 1);
}
pub(super) fn check_echo(enabled: bool) {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let stack =
        TcpStackDirect::with_config(tun.into(), TunServerConfig::new().icmp_enabled(enabled))
            .unwrap();
    if !enabled {
        peer.send(&ipv4_request()).unwrap();
        peer.send(&ipv6_request()).unwrap();
        confirm_tcp(&peer);
        assert!(stack.is_running());
        return;
    }
    for request in [ipv4_request(), ipv6_request()] {
        peer.send(&request).unwrap();
        verify_response(&peer, request[0] >> 4);
    }
}
fn ipv4_request() -> Vec<u8> {
    let ipv4_src = [10, 0, 0, 2];
    let ipv4_dst = [1, 1, 1, 1];
    let mut ipv4_request = Vec::new();
    etherparse::PacketBuilder::ipv4(ipv4_src, ipv4_dst, 64)
        .icmpv4_echo_request(17, 23)
        .write(&mut ipv4_request, b"ping")
        .unwrap();
    ipv4_request
}
fn ipv6_request() -> Vec<u8> {
    let ipv6_src = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let ipv6_dst = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
    let mut ipv6_request = Vec::new();
    etherparse::PacketBuilder::ipv6(ipv6_src.octets(), ipv6_dst.octets(), 64)
        .icmpv6_echo_request(17, 23)
        .write(&mut ipv6_request, b"ping")
        .unwrap();
    ipv6_request
}
fn confirm_tcp(peer: &UnixDatagram) {
    peer.send(&super::handshake::startup_syn()).unwrap();
    let mut response = [0; 1500];
    let n = peer.recv(&mut response).unwrap();
    let ip = Ipv4Packet::new_checked(&response[..n]).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.syn() && tcp.ack() && !tcp.rst());
}
fn verify_response(peer: &UnixDatagram, version: u8) {
    let ipv4_src = [10, 0, 0, 2];
    let ipv4_dst = [1, 1, 1, 1];
    let ipv6_src = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let ipv6_dst = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
    let mut response = [0; 1500];
    let result = peer.recv(&mut response);
    let response = &response[..result.unwrap()];
    if version == 4 {
        assert_icmpv4_reply(response, ipv4_dst, ipv4_src);
    } else {
        assert_icmpv6_reply(response, ipv6_dst, ipv6_src);
    }
}
fn assert_icmpv4_reply(response: &[u8], source: [u8; 4], destination: [u8; 4]) {
    use smoltcp::wire::{Icmpv4Message, Icmpv4Packet};

    let ip = Ipv4Packet::new_checked(response).unwrap();
    assert_eq!(ip.src_addr().octets(), source);
    assert_eq!(ip.dst_addr().octets(), destination);
    assert!(ip.verify_checksum());
    let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(icmp.msg_type(), Icmpv4Message::EchoReply);
    assert_eq!((icmp.echo_ident(), icmp.echo_seq_no()), (17, 23));
    assert_eq!(icmp.data(), b"ping");
    assert!(icmp.verify_checksum());
}

fn assert_icmpv6_reply(response: &[u8], source: Ipv6Address, destination: Ipv6Address) {
    use smoltcp::wire::{Icmpv6Message, Icmpv6Packet};

    let ip = Ipv6Packet::new_checked(response).unwrap();
    assert_eq!(ip.src_addr(), source);
    assert_eq!(ip.dst_addr(), destination);
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(icmp.msg_type(), Icmpv6Message::EchoReply);
    assert_eq!((icmp.echo_ident(), icmp.echo_seq_no()), (17, 23));
    assert_eq!(icmp.payload(), b"ping");
    assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
}
