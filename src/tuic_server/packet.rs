use super::*;
use crate::tuic_packet::Header;

pub(super) fn serialize_address(location: &NetLocation) -> bytes::Bytes {
    let mut bytes = Vec::with_capacity(MAX_ADDRESS_BYTES_LEN);
    match location.address() {
        Address::Hostname(host) => {
            bytes.extend_from_slice(&[0, host.len() as u8]);
            bytes.extend_from_slice(host.as_bytes())
        }
        Address::Ipv4(ip) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets())
        }
        Address::Ipv6(ip) => {
            bytes.push(2);
            bytes.extend_from_slice(&ip.octets())
        }
    }
    bytes.extend_from_slice(&location.port().to_be_bytes());
    bytes.into()
}

pub(super) struct UdpPacket<'a> {
    pub(super) assoc_id: u16,
    pub(super) packet_id: u16,
    pub(super) frag_total: u8,
    pub(super) frag_id: u8,
    pub(super) remote_location: Option<NetLocation>,
    pub(super) payload_fragment: &'a [u8],
}

pub(super) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub(super) fn parse_udp_packet(data: &[u8]) -> io::Result<UdpPacket<'_>> {
    if data.len() < 11 {
        return Err(io::Error::other("decode UDP message: too short"));
    }
    let size = u16::from_be_bytes([data[8], data[9]]) as usize;
    let (remote_location, offset) = destination(data, size)?;
    if data[6] == 0 || data[7] >= data[6] {
        return Err(invalid("invalid TUIC fragment index"));
    }
    let payload_fragment = data
        .get(offset..offset + size)
        .ok_or_else(|| invalid("truncated TUIC UDP payload"))?;
    Ok(UdpPacket {
        assoc_id: u16::from_be_bytes([data[2], data[3]]),
        packet_id: u16::from_be_bytes([data[4], data[5]]),
        frag_total: data[6],
        frag_id: data[7],
        remote_location,
        payload_fragment,
    })
}

fn destination(data: &[u8], payload_size: usize) -> io::Result<(Option<NetLocation>, usize)> {
    let data_len = data.len();
    let address_type = data[10];
    match address_type {
        0xff => Ok((None, 11)),
        0 => hostname(data, payload_size),
        1 if data_len < 17 + payload_size => {
            Err(io::Error::other("decode UDP message: IPv4 too short"))
        }
        2 if data_len < 29 + payload_size => {
            Err(io::Error::other("decode UDP message: IPv6 too short"))
        }
        1 => Ok(ip(data, ipv4(data), 15)),
        2 => Ok(ip(data, ipv6(data), 27)),
        _ => Err(io::Error::other(format!(
            "decode UDP message: invalid address type: {address_type}"
        ))),
    }
}
fn ipv4(data: &[u8]) -> Address {
    Address::Ipv4(Ipv4Addr::new(data[11], data[12], data[13], data[14]))
}
fn ipv6(data: &[u8]) -> Address {
    Address::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[11..27]).unwrap()))
}
fn ip(data: &[u8], address: Address, end: usize) -> (Option<NetLocation>, usize) {
    let port = u16::from_be_bytes([data[end], data[end + 1]]);
    (Some(NetLocation::new(address, port)), end + 2)
}
fn hostname(data: &[u8], payload_size: usize) -> io::Result<(Option<NetLocation>, usize)> {
    let data_len = data.len();
    if data_len < 14 {
        return Err(std::io::Error::other(
            "decode UDP message: hostname too short",
        ));
    }
    let address_len = data[11] as usize;
    if data_len < 12 + address_len + 2 + payload_size {
        return Err(std::io::Error::other(
            "decode UDP message: truncated hostname",
        ));
    }
    let address_bytes = &data[12..12 + address_len];
    let address = decode_hostname(address_bytes)?;
    Ok(ip(data, address, 12 + address_len))
}
fn decode_hostname(address_bytes: &[u8]) -> io::Result<Address> {
    let address_str = str::from_utf8(address_bytes)
        .map_err(|e| std::io::Error::other(format!("decode UDP message: invalid UTF-8: {e}")))?;
    // Although this is supposed to be a hostname, some clients will pass
    // ipv4 and ipv6 addresses as well, so parse it rather than directly
    // using Address:Hostname enum.
    let address = crate::address::parse_address(address_str)
        .map_err(|e| std::io::Error::other(format!("decode UDP message: invalid address: {e}")))?;
    Ok(address)
}

impl Header {
    pub(super) fn send(
        &self,
        connection: &quinn::Connection,
        payload: &[u8],
        max: usize,
    ) -> io::Result<()> {
        let overhead = 10 + self.address.len();
        if payload.len() + overhead <= max {
            return connection
                .send_datagram(self.encode(0, 1, payload))
                .map_err(|e| io::Error::other(format!("Failed to send datagram: {e}")));
        }
        if max <= overhead || max <= 11 {
            return Err(invalid("QUIC datagram cannot fit UDP header"));
        }
        let (first, rest) = payload.split_at(max - overhead);
        let fragments = rest.chunks(max - 11);
        let count =
            u8::try_from(1 + fragments.len()).map_err(|_| invalid("too many UDP fragments"))?;
        self.fragments(connection, std::iter::once(first).chain(fragments), count)
    }
    fn fragments<'a>(
        &self,
        connection: &quinn::Connection,
        chunks: impl Iterator<Item = &'a [u8]>,
        count: u8,
    ) -> io::Result<()> {
        for (id, chunk) in chunks.enumerate() {
            let data = self.encode(id as u8, count, chunk);
            connection.send_datagram(data).map_err(|e| {
                io::Error::other(format!("Failed to send datagram fragment {id}: {e}"))
            })?;
        }
        Ok(())
    }
}
