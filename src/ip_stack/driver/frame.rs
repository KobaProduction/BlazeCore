//! Validates packets before the stack reads their flow addresses.

use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::net::{IpAddr, SocketAddr};

pub(super) struct PacketInfo {
    pub(super) protocol: IpProtocol,
    pub(super) source: SocketAddr,
    pub(super) target: SocketAddr,
    pub(super) syn: bool,
    pub(super) transport_offset: usize,
    pub(super) length: usize,
}

/// Rejects fragments and extensions before interpreting any transport header.
pub(super) fn packet_info(packet: &[u8]) -> Option<PacketInfo> {
    let ip = match packet.first()? >> 4 {
        4 => ipv4(packet)?,
        6 => ipv6(packet)?,
        _ => return None,
    };
    let (src, dst) = (ip.src, ip.dst);
    if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast() {
        return None;
    }
    ip.info()
}
impl IpPayload<'_> {
    fn info(self) -> Option<PacketInfo> {
        let IpPayload {
            protocol,
            src,
            dst,
            payload,
            offset,
        } = self;
        let (sport, dport, syn, length) = match protocol {
            IpProtocol::Tcp => tcp(payload, src, dst)?,
            IpProtocol::Udp => udp(payload, src, dst)?,
            _ => return None,
        };
        Some(PacketInfo {
            protocol,
            source: SocketAddr::new(src, sport),
            target: SocketAddr::new(dst, dport),
            syn,
            transport_offset: offset,
            length: offset + length,
        })
    }
}
struct IpPayload<'a> {
    protocol: IpProtocol,
    src: IpAddr,
    dst: IpAddr,
    payload: &'a [u8],
    offset: usize,
}
fn ipv4(packet: &[u8]) -> Option<IpPayload<'_>> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.frag_offset() != 0 || ip.more_frags() || !ip.verify_checksum() {
        return None;
    }
    Some(IpPayload {
        protocol: ip.next_header(),
        src: ip.src_addr().into(),
        dst: ip.dst_addr().into(),
        payload: ip.payload(),
        offset: ip.header_len() as usize,
    })
}
fn ipv6(packet: &[u8]) -> Option<IpPayload<'_>> {
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    // Mapped addresses can bypass the checks below and become loopback targets in socket APIs.
    if ip.src_addr().to_ipv4_mapped().is_some() || ip.dst_addr().to_ipv4_mapped().is_some() {
        return None;
    }
    Some(IpPayload {
        protocol: ip.next_header(),
        src: ip.src_addr().into(),
        dst: ip.dst_addr().into(),
        payload: ip.payload(),
        offset: 40,
    })
}
fn tcp(payload: &[u8], src: IpAddr, dst: IpAddr) -> Option<(u16, u16, bool, usize)> {
    let tcp = TcpPacket::new_checked(payload).ok()?;
    if !tcp.verify_checksum(&src.into(), &dst.into()) {
        return None;
    }
    Some((
        tcp.src_port(),
        tcp.dst_port(),
        tcp.syn() && !tcp.ack(),
        payload.len(),
    ))
}
fn udp(payload: &[u8], src: IpAddr, dst: IpAddr) -> Option<(u16, u16, bool, usize)> {
    let udp = UdpPacket::new_checked(payload).ok()?;
    if !udp.verify_checksum(&src.into(), &dst.into()) {
        return None;
    }
    Some((udp.src_port(), udp.dst_port(), false, udp.len() as usize))
}
