//! Dispatch an ingress batch to smoltcp or the asynchronous UDP reader.
use super::*;

pub(super) type TcpFlow = (SocketAddr, SocketAddr, bool);
pub(super) type StackPacket = (PacketBuffer, Option<TcpFlow>);
pub(super) fn read_ingress_batch(
    device: &mut DirectDevice<impl PacketIo>,
    config: &StackConfig,
    udp_tx: &Sender<PacketBuffer>,
) -> io::Result<(usize, Vec<StackPacket>)> {
    let mut stack_packets = Vec::new();
    let mut packets_read = 0;

    while packets_read < MAX_PACKET_BATCH {
        let Some(pkt) = device.try_recv()? else {
            break;
        };
        packets_read += 1;
        if let Some(packet) = dispatch(pkt, config, udp_tx) {
            stack_packets.push(packet);
        }
    }
    Ok((packets_read, stack_packets))
}
fn dispatch(
    pkt: PacketBuffer,
    config: &StackConfig,
    udp_tx: &Sender<PacketBuffer>,
) -> Option<StackPacket> {
    let protocol = accepted_protocol(&pkt)?;
    match protocol {
        IpProtocol::Tcp if config.tcp_enabled => {
            extract_tcp_info(&pkt).map(|flow| (pkt, Some(flow)))
        }
        IpProtocol::Icmp | IpProtocol::Icmpv6 if config.icmp_enabled => Some((pkt, None)),
        IpProtocol::Udp if config.udp_enabled => {
            let _ = udp_tx.try_send(pkt);
            None
        }
        _ => {
            trace!("ignoring packet with protocol {:?}", protocol);
            None
        }
    }
}

fn accepted_protocol(pkt: &[u8]) -> Option<IpProtocol> {
    if should_filter_packet(pkt) {
        trace!("Filtered packet, len={}", pkt.len());
        return None;
    }

    let protocol = get_ip_protocol(pkt)?;
    trace!(
        "Received packet: protocol={:?}, len={}",
        protocol,
        pkt.len()
    );
    Some(protocol)
}
/// Extract IP protocol from a raw IP packet.
fn get_ip_protocol(packet: &[u8]) -> Option<IpProtocol> {
    if packet.is_empty() {
        return None;
    }

    let version = packet[0] >> 4;
    match version {
        4 => Ipv4Packet::new_checked(packet)
            .ok()
            .map(|p| p.next_header()),
        6 => Ipv6Packet::new_checked(packet)
            .ok()
            .map(|p| p.next_header()),
        _ => None,
    }
}

/// Extract TCP connection info from a raw IP packet.
fn extract_tcp_info(packet: &[u8]) -> Option<TcpFlow> {
    if packet.is_empty() {
        return None;
    }

    let version = packet[0] >> 4;
    match version {
        4 => tcp_v4(packet),
        6 => tcp_v6(packet),
        _ => None,
    }
}
fn tcp_v4(packet: &[u8]) -> Option<TcpFlow> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp || ip.frag_offset() != 0 || ip.more_frags() {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let src_addr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip.src_addr().octets())),
        tcp.src_port(),
    );
    let dst_addr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip.dst_addr().octets())),
        tcp.dst_port(),
    );
    let is_syn = tcp.syn() && !tcp.ack();
    Some((src_addr, dst_addr, is_syn))
}
fn tcp_v6(packet: &[u8]) -> Option<TcpFlow> {
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let src_addr = SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip.src_addr().octets())),
        tcp.src_port(),
    );
    let dst_addr = SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip.dst_addr().octets())),
        tcp.dst_port(),
    );
    let is_syn = tcp.syn() && !tcp.ack();
    Some((src_addr, dst_addr, is_syn))
}

/// Check if an IP packet should be filtered.
pub(super) fn should_filter_packet(packet: &[u8]) -> bool {
    if packet.is_empty() {
        return true;
    }

    let version = packet[0] >> 4;
    match version {
        4 => Ipv4Packet::new_checked(packet)
            .map_or(true, |ip| filter_v4(ip.src_addr(), ip.dst_addr())),
        6 => Ipv6Packet::new_checked(packet)
            .map_or(true, |ip| filter_v6(ip.src_addr(), ip.dst_addr())),
        _ => true,
    }
}
fn filter_v4(src: Ipv4Address, dst: Ipv4Address) -> bool {
    src.octets() == [0; 4]
        || (224..=239).contains(&src.octets()[0])
        || dst.octets() == [255; 4]
        || (224..=239).contains(&dst.octets()[0])
        || dst.octets() == [0; 4]
}
fn filter_v6(src: Ipv6Address, dst: Ipv6Address) -> bool {
    src.to_ipv4_mapped().is_some()
        || dst.to_ipv4_mapped().is_some()
        || src.octets() == [0; 16]
        || dst.octets()[0] == 0xff
        || dst.octets() == [0; 16]
}
