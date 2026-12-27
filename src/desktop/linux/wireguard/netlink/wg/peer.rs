use super::*;
#[derive(Default)]
pub(super) struct PeerReadback {
    public_key: Option<[u8; 32]>,
    has_preshared_key: Option<bool>,
    preshared_key_matches: bool,
    endpoint: Option<SocketAddr>,
    keepalive: Option<u32>,
    allowed_ips: Vec<IpNetwork>,
    last_handshake: Option<u64>,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
}

impl PeerReadback {
    pub(super) fn parse(
        attributes: Attributes<'_>,
        expected_psk: Option<&[u8; 32]>,
        protocol: Protocol,
    ) -> io::Result<Self> {
        let mut peer = Self {
            preshared_key_matches: expected_psk.is_none(),
            ..Self::default()
        };
        let mut protocol_version = None;
        let mut flags = None;
        for attribute in attributes {
            let attribute = attribute?;
            match attribute.kind {
                PEER_FLAGS if protocol == Protocol::Amneziawg => {
                    unique(&mut flags, u32::from_ne_bytes(attribute.scalar()?))?;
                }
                PEER_PROTOCOL_VERSION => Self::check_version(&mut protocol_version, attribute)?,
                _ => peer.read(attribute, protocol, expected_psk)?,
            }
        }
        Self::check_flags(protocol, flags)?;
        Ok(peer)
    }

    fn check_flags(protocol: Protocol, flags: Option<u32>) -> io::Result<()> {
        if protocol == Protocol::Amneziawg && flags != Some(awg::PEER_PROTOCOL_FLAG) {
            return Err(invalid("invalid native AmneziaWG peer flags"));
        }
        Ok(())
    }

    fn check_version(
        protocol_version: &mut Option<u32>,
        attribute: Attribute<'_>,
    ) -> io::Result<()> {
        let version = u32::from_ne_bytes(attribute.scalar()?);
        unique(protocol_version, version)?;
        if version != 1 {
            return Err(invalid("unsupported WireGuard peer protocol version"));
        }
        Ok(())
    }
    fn read(
        &mut self,
        attribute: Attribute<'_>,
        protocol: Protocol,
        expected_psk: Option<&[u8; 32]>,
    ) -> io::Result<()> {
        match attribute.kind {
            PEER_PUBLIC_KEY => unique(&mut self.public_key, attribute.scalar()?)?,
            PEER_PRESHARED_KEY => self.read_psk(attribute, expected_psk)?,
            PEER_ENDPOINT => unique(&mut self.endpoint, read_endpoint(attribute)?)?,
            PEER_KEEPALIVE => unique(&mut self.keepalive, read_keepalive(attribute, protocol)?)?,
            PEER_HANDSHAKE => unique(&mut self.last_handshake, handshake(attribute)?)?,
            PEER_RX_BYTES => unique(&mut self.rx_bytes, u64::from_ne_bytes(attribute.scalar()?))?,
            PEER_TX_BYTES => unique(&mut self.tx_bytes, u64::from_ne_bytes(attribute.scalar()?))?,
            PEER_PREFIXES => read_prefixes(attribute.nested()?, &mut self.allowed_ips)?,
            _ => {}
        }
        Ok(())
    }
    fn read_psk(
        &mut self,
        attribute: Attribute<'_>,
        expected_psk: Option<&[u8; 32]>,
    ) -> io::Result<()> {
        let nonzero = nonzero_key(&attribute)?;
        unique(&mut self.has_preshared_key, nonzero)?;
        let expected = expected_psk.unwrap_or(&[0; 32]);
        self.preshared_key_matches = bool::from(attribute.data.ct_eq(expected.as_slice()));
        Ok(())
    }
    pub(super) fn finish(self) -> io::Result<PeerSnapshot> {
        Ok(PeerSnapshot {
            public_key: self
                .public_key
                .ok_or_else(|| invalid("missing WireGuard peer key"))?,
            has_preshared_key: self.has_preshared_key.unwrap_or(false),
            preshared_key_matches: self.preshared_key_matches,
            endpoint: self.endpoint,
            keepalive: self.keepalive.unwrap_or(0),
            allowed_ips: self.allowed_ips,
            last_handshake: self.last_handshake.filter(|time| *time != 0),
            rx_bytes: self.rx_bytes.unwrap_or(0),
            tx_bytes: self.tx_bytes.unwrap_or(0),
        })
    }

    pub(super) fn extend(self, current: &mut PeerSnapshot) -> io::Result<()> {
        if self.public_key != Some(current.public_key)
            || self.has_preshared_key.is_some()
            || self.endpoint.is_some()
            || self.keepalive.is_some()
            || self.last_handshake.is_some()
            || self.rx_bytes.is_some()
            || self.tx_bytes.is_some()
        {
            return Err(invalid(
                "unexpected extra peer data in single-peer WireGuard dump",
            ));
        }
        if current.allowed_ips.len() + self.allowed_ips.len() > MAX_PREFIXES {
            return Err(invalid("WireGuard peer prefix limit exceeded"));
        }
        current.allowed_ips.extend(self.allowed_ips);
        Ok(())
    }
}

fn read_keepalive(attribute: Attribute<'_>, protocol: Protocol) -> io::Result<u32> {
    match protocol {
        Protocol::Wireguard => Ok(u32::from(u16::from_ne_bytes(attribute.scalar()?))),
        Protocol::Amneziawg => Ok(u32::from_ne_bytes(attribute.scalar()?)),
    }
}
fn handshake(attribute: Attribute<'_>) -> io::Result<u64> {
    let value: [u8; 16] = attribute.scalar()?;
    let seconds = i64::from_ne_bytes(value[..8].try_into().unwrap());
    let fraction = i64::from_ne_bytes(value[8..].try_into().unwrap());
    if seconds < 0 || !(0..1_000_000_000).contains(&fraction) {
        return Err(invalid("invalid WireGuard handshake timestamp"));
    }
    Ok(seconds as u64)
}

fn read_endpoint(attribute: Attribute<'_>) -> io::Result<SocketAddr> {
    let bytes = attribute.data;
    if attribute.flags != 0 || bytes.len() < 4 {
        return Err(invalid("invalid WireGuard peer socket address"));
    }
    let family = u16::from_ne_bytes(bytes[..2].try_into().unwrap());
    let port = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
    match (family, bytes.len()) {
        (IPV4, 16) => {
            let address: [u8; 4] = bytes[4..8].try_into().unwrap();
            Ok(SocketAddrV4::new(Ipv4Addr::from(address), port).into())
        }
        (IPV6, 28) => {
            let address: [u8; 16] = bytes[8..24].try_into().unwrap();
            let flow = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
            let scope = u32::from_ne_bytes(bytes[24..28].try_into().unwrap());
            Ok(SocketAddrV6::new(Ipv6Addr::from(address), port, flow, scope).into())
        }
        _ => Err(invalid("unsupported WireGuard peer socket address")),
    }
}

fn read_prefixes(prefixes: Attributes<'_>, output: &mut Vec<IpNetwork>) -> io::Result<()> {
    for prefix in prefixes {
        let prefix = prefix?;
        if prefix.kind != 0 || output.len() == MAX_PREFIXES {
            return Err(invalid("invalid WireGuard peer prefix list"));
        }
        output.push(read_prefix(prefix.nested()?)?);
    }
    Ok(())
}

fn read_prefix(attributes: Attributes<'_>) -> io::Result<IpNetwork> {
    let mut family = None;
    let mut address = None;
    let mut prefix = None;
    for attribute in attributes {
        let attribute = attribute?;
        match attribute.kind {
            IP_FAMILY => unique(&mut family, u16::from_ne_bytes(attribute.scalar()?))?,
            IP_ADDRESS if attribute.flags == 0 => unique(&mut address, attribute.data)?,
            IP_PREFIX => unique(&mut prefix, attribute.scalar::<1>()?[0])?,
            _ => {}
        }
    }
    let ip = prefix_address(family, address)?;
    let prefix = prefix.ok_or_else(|| invalid("missing WireGuard IP prefix length"))?;
    let network =
        IpNetwork::new(ip, prefix).map_err(|_| invalid("invalid WireGuard IP prefix length"))?;
    if network.network() != ip {
        return Err(invalid("WireGuard peer prefix contains host bits"));
    }
    Ok(network)
}
fn prefix_address(family: Option<u16>, address: Option<&[u8]>) -> io::Result<IpAddr> {
    let ip = match (family, address) {
        (Some(IPV4), Some(&[a, b, c, d])) => IpAddr::V4(Ipv4Addr::from([a, b, c, d])),
        (Some(IPV6), Some(bytes)) if bytes.len() == 16 => {
            let address: [u8; 16] = bytes.try_into().unwrap();
            IpAddr::V6(Ipv6Addr::from(address))
        }
        _ => return Err(invalid("invalid WireGuard peer IP address")),
    };
    Ok(ip)
}
