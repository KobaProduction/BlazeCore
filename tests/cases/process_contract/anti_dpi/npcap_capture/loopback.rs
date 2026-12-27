use super::*;
struct LoopbackIpv4<'a> {
    transport: &'a [u8],
    flags: u16,
    ttl: u8,
}

fn parse_loopback_ipv4(packet: &[u8], protocol: u8) -> Option<LoopbackIpv4<'_>> {
    let ipv4 = packet.strip_prefix(&2u32.to_ne_bytes())?;
    let header = ipv4.get(..20)?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let flags = u16::from_be_bytes([header[6], header[7]]);
    if header[0] >> 4 != 4
        || header_len < 20
        || header[9] != protocol
        || flags & 0x3fff != 0
        || header[12..16] != Ipv4Addr::LOCALHOST.octets()
        || header[16..20] != Ipv4Addr::LOCALHOST.octets()
    {
        return None;
    }
    Some(LoopbackIpv4 {
        transport: ipv4.get(header_len..total_len)?,
        flags,
        ttl: header[8],
    })
}

pub(super) fn parse_loopback_udp(
    packet: &[u8],
    destination_port: u16,
    expected: &[u8],
) -> Option<CapturedUdp> {
    let ipv4 = parse_loopback_ipv4(packet, 17)?;
    let udp = ipv4.transport;
    let ports = udp.get(..8)?;
    let source_port = u16::from_be_bytes([ports[0], ports[1]]);
    let destination = u16::from_be_bytes([ports[2], ports[3]]);
    let udp_len = usize::from(u16::from_be_bytes([ports[4], ports[5]]));
    (source_port != 0
        && destination == destination_port
        && udp.len() == udp_len
        && &udp[8..] == expected)
        .then_some(CapturedUdp {
            source_port,
            dont_fragment: ipv4.flags & 0x4000 != 0,
            ttl: ipv4.ttl,
        })
}

pub(super) fn parse_loopback_syn(packet: &[u8], destination_port: u16) -> Option<CapturedSyn> {
    let tcp = parse_loopback_tcp(packet, destination_port)?;
    tcp.is_syn().then_some(CapturedSyn {
        source_port: tcp.source_port,
        ttl: tcp.ttl,
    })
}

pub(super) struct LoopbackTcp<'a> {
    pub(super) source_port: u16,
    pub(super) sequence: u32,
    pub(super) flags: u8,
    pub(super) payload: &'a [u8],
    pub(super) ttl: u8,
}

impl LoopbackTcp<'_> {
    pub(super) fn is_syn(&self) -> bool {
        self.flags & 0x12 == 0x02
    }
}

pub(super) fn parse_loopback_tcp(packet: &[u8], destination_port: u16) -> Option<LoopbackTcp<'_>> {
    let ipv4 = parse_loopback_ipv4(packet, 6)?;
    let tcp = ipv4.transport.get(..20)?;
    let header_len = usize::from(tcp[12] >> 4) * 4;
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination = u16::from_be_bytes([tcp[2], tcp[3]]);
    if source_port == 0 || destination != destination_port || header_len < 20 {
        return None;
    }
    let payload = ipv4.transport.get(header_len..)?;
    Some(LoopbackTcp {
        source_port,
        sequence: u32::from_be_bytes(tcp[4..8].try_into().ok()?),
        flags: tcp[13],
        payload,
        ttl: ipv4.ttl,
    })
}
