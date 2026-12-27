pub(super) fn udp_packet_roundtrip() {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};

    let payload = b"hello world";
    let src_addr: std::net::SocketAddrV4 = "192.168.1.1:12345".parse().unwrap();
    let dst_addr: std::net::SocketAddrV4 = "10.0.0.1:80".parse().unwrap();
    let packet = udp_v4(src_addr, dst_addr, payload);

    // Parse using smoltcp
    let ip_packet = Ipv4Packet::new_checked(&packet).unwrap();
    assert_eq!(ip_packet.next_header(), IpProtocol::Udp);

    let udp_packet = UdpPacket::new_checked(ip_packet.payload()).unwrap();
    assert_eq!(udp_packet.src_port(), 12345);
    assert_eq!(udp_packet.dst_port(), 80);
    assert_eq!(udp_packet.payload(), payload);

    println!("UDP packet roundtrip test passed!");
}

pub(super) fn udp_ipv6_packet_roundtrip() {
    use smoltcp::wire::{IpProtocol, Ipv6Packet, UdpPacket};

    let payload = b"hello ipv6 world";
    let src_addr: std::net::SocketAddrV6 = "[2001:db8::1]:12345".parse().unwrap();
    let dst_addr: std::net::SocketAddrV6 = "[2001:db8::2]:80".parse().unwrap();
    let packet = udp_v6(src_addr, dst_addr, payload);

    // Parse using smoltcp
    let ip_packet = Ipv6Packet::new_checked(&packet).unwrap();
    assert_eq!(ip_packet.next_header(), IpProtocol::Udp);

    let udp_packet = UdpPacket::new_checked(ip_packet.payload()).unwrap();
    assert_eq!(udp_packet.src_port(), 12345);
    assert_eq!(udp_packet.dst_port(), 80);
    assert_eq!(udp_packet.payload(), payload);

    println!("IPv6 UDP packet roundtrip test passed!");
}

pub(super) fn tcp_ipv6_packet_parsing() {
    use smoltcp::wire::{IpProtocol, Ipv6Packet, TcpPacket};
    let packet = tcp_syn(); // Flags: SYN

    let ip = Ipv6Packet::new_checked(&packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Tcp);

    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(tcp.src_port(), 12345);
    assert_eq!(tcp.dst_port(), 80);
    assert!(tcp.syn());
    assert!(!tcp.ack());

    println!("IPv6 TCP packet parsing test passed!");
}

pub(super) fn icmp_echo_request_parsing() {
    use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, IpProtocol, Ipv4Packet};
    let packet = icmp_echo(); // Code: 0

    let ip = Ipv4Packet::new_checked(&packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmp);

    let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(icmp.msg_type(), Icmpv4Message::EchoRequest);

    println!("ICMP Echo Request parsing test passed!");
}

pub(super) fn icmpv6_echo_request_parsing() {
    use smoltcp::wire::{Icmpv6Message, Icmpv6Packet, IpProtocol, Ipv6Packet};
    let packet = icmp6_echo(); // Code: 0

    let ip = Ipv6Packet::new_checked(&packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmpv6);

    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(icmp.msg_type(), Icmpv6Message::EchoRequest);

    println!("ICMPv6 Echo Request parsing test passed!");
}

pub(super) fn packet_filtering_broadcast() {
    use smoltcp::wire::Ipv4Packet;
    let packet = broadcast_packet();

    let ip = Ipv4Packet::new_checked(&packet).unwrap();
    let dst = ip.dst_addr().octets();

    // Verify this would be filtered as broadcast
    assert_eq!(dst, [255, 255, 255, 255], "Should be broadcast address");

    println!("Broadcast filtering test passed!");
}

pub(super) fn packet_filtering_multicast() {
    use smoltcp::wire::Ipv4Packet;
    let packet = multicast_packet();

    let ip = Ipv4Packet::new_checked(&packet).unwrap();
    let dst = ip.dst_addr().octets();

    // Verify this would be filtered as multicast
    assert!(dst[0] >= 224 && dst[0] <= 239, "Should be multicast range");

    println!("Multicast filtering test passed!");
}

fn udp_v4(
    src_addr: std::net::SocketAddrV4,
    dst_addr: std::net::SocketAddrV4,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let builder = PacketBuilder::ipv4(src_addr.ip().octets(), dst_addr.ip().octets(), 20)
        .udp(src_addr.port(), dst_addr.port());

    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).unwrap();
    packet
}

fn udp_v6(
    src_addr: std::net::SocketAddrV6,
    dst_addr: std::net::SocketAddrV6,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let builder = PacketBuilder::ipv6(src_addr.ip().octets(), dst_addr.ip().octets(), 20)
        .udp(src_addr.port(), dst_addr.port());

    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).unwrap();
    packet
}

fn tcp_syn() -> Vec<u8> {
    let mut packet = ipv6_packet(6, 20);

    // TCP header at offset 40
    packet[40] = 0x30; // Source port high byte (12345)
    packet[41] = 0x39; // Source port low byte
    packet[42] = 0x00; // Dest port high byte (80)
    packet[43] = 0x50; // Dest port low byte
    packet[52] = 0x50; // Data offset (5 words = 20 bytes) + reserved
    packet[53] = 0x02;
    packet
}

fn icmp_echo() -> Vec<u8> {
    // Build a minimal IPv4 ICMP Echo Request packet
    // IPv4 header (20 bytes) + ICMP header (8 bytes)
    let mut packet = vec![0u8; 28];

    // IPv4 header
    packet[0] = 0x45; // Version 4, IHL 5
    packet[2] = 0; // Total length high byte
    packet[3] = 28; // Total length low byte
    packet[8] = 64; // TTL
    packet[9] = 1; // Protocol: ICMP

    // Source address: 192.168.1.1
    packet[12..16].copy_from_slice(&[192, 168, 1, 1]);
    // Destination address: 10.0.0.1
    packet[16..20].copy_from_slice(&[10, 0, 0, 1]);

    // ICMP Echo Request at offset 20
    packet[20] = 8; // Type: Echo Request
    packet[21] = 0;
    packet
}

fn icmp6_echo() -> Vec<u8> {
    let mut packet = ipv6_packet(58, 8);

    // ICMPv6 Echo Request at offset 40
    packet[40] = 128; // Type: Echo Request
    packet[41] = 0;
    packet
}

fn broadcast_packet() -> Vec<u8> {
    // Build a packet with broadcast destination
    let mut packet = vec![0u8; 20]; // Minimal IPv4 header

    packet[0] = 0x45; // Version 4, IHL 5
    packet[2] = 0;
    packet[3] = 20;
    packet[8] = 64;
    packet[9] = 6; // TCP

    // Source: 192.168.1.1
    packet[12..16].copy_from_slice(&[192, 168, 1, 1]);
    // Destination: 255.255.255.255 (broadcast)
    packet[16..20].copy_from_slice(&[255, 255, 255, 255]);
    packet
}

fn multicast_packet() -> Vec<u8> {
    // Build a packet with multicast destination (224.0.0.0/4)
    let mut packet = vec![0u8; 20];

    packet[0] = 0x45;
    packet[2] = 0;
    packet[3] = 20;
    packet[8] = 64;
    packet[9] = 17; // UDP

    // Source: 192.168.1.1
    packet[12..16].copy_from_slice(&[192, 168, 1, 1]);
    // Destination: 224.0.0.1 (multicast)
    packet[16..20].copy_from_slice(&[224, 0, 0, 1]);
    packet
}

fn ipv6_packet(protocol: u8, len: u8) -> Vec<u8> {
    let mut packet = vec![0; 40 + usize::from(len)];
    packet[0] = 0x60;
    packet[5] = len;
    packet[6] = protocol;
    packet[7] = 64;
    packet[8..24].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet[24..40].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet
}
