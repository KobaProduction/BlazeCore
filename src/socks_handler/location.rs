use super::*;

pub async fn read_location<T: AsyncReadExt + Unpin>(
    stream: &mut T,
    stream_reader: &mut StreamReader,
) -> std::io::Result<NetLocation> {
    let address_type = stream_reader.read_u8(stream).await?;
    match address_type {
        ADDR_TYPE_IPV4 => Ok(ipv4(stream_reader.read_slice(stream, 6).await?)),
        ADDR_TYPE_IPV6 => Ok(ipv6(stream_reader.read_slice(stream, 18).await?)),
        ADDR_TYPE_DOMAIN_NAME => {
            let address_len = stream_reader.read_u8(stream).await? as usize;

            let address_bytes = stream_reader.read_slice(stream, address_len + 2).await?;
            buffered_domain(address_bytes, address_len)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unknown address type: {address_type}"),
        )),
    }
}

fn ipv4(buf: &[u8]) -> NetLocation {
    let addr = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let port = u16::from_be_bytes([buf[4], buf[5]]);
    NetLocation::new(Address::Ipv4(addr), port)
}
fn ipv6(buf: &[u8]) -> NetLocation {
    let addr = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&buf[0..16]).unwrap());
    let port = u16::from_be_bytes([buf[16], buf[17]]);
    NetLocation::new(Address::Ipv6(addr), port)
}
fn buffered_domain(buf: &[u8], len: usize) -> io::Result<NetLocation> {
    let domain = std::str::from_utf8(&buf[..len]).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to decode address: {e}"),
        )
    })?;
    let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
    // Some clients pass IP addresses as hostnames.
    Ok(NetLocation::new(
        crate::address::parse_address(domain)?,
        port,
    ))
}
/// Read a SOCKS5-format address directly from an AsyncRead stream.
///
/// This is a simpler version of `read_location` that doesn't use `StreamReader`.
/// Use this when the protocol has its own framing (e.g., H2 streams, AnyTLS frames).
///
/// SOCKS5 address format (also used in UoT V2 Request header):
/// - 0x01: IPv4 (4 bytes) + port (2 bytes)
/// - 0x03: Domain (1 byte len + domain) + port (2 bytes)
/// - 0x04: IPv6 (16 bytes) + port (2 bytes)
pub async fn read_location_direct<T: AsyncReadExt + Unpin>(
    stream: &mut T,
) -> std::io::Result<NetLocation> {
    match stream.read_u8().await? {
        ADDR_TYPE_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            Ok(ipv4(&buf))
        }
        ADDR_TYPE_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            Ok(ipv6(&buf))
        }
        ADDR_TYPE_DOMAIN_NAME => direct_domain(stream).await,
        kind => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unknown address type: {kind}"),
        )),
    }
}
async fn direct_domain<T: AsyncReadExt + Unpin>(stream: &mut T) -> io::Result<NetLocation> {
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let domain_len = len[0] as usize;

    let mut buf = vec![0u8; domain_len + 2];
    stream.read_exact(&mut buf).await?;

    let domain = std::str::from_utf8(&buf[..domain_len]).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid domain encoding: {e}"),
        )
    })?;
    let port = u16::from_be_bytes([buf[domain_len], buf[domain_len + 1]]);

    // Parse as Address to handle IP literals passed as domain
    Ok(NetLocation::new(
        crate::address::parse_address(domain)?,
        port,
    ))
}

pub fn write_location_to_vec(location: &NetLocation) -> std::io::Result<Vec<u8>> {
    let (address, port) = location.components();
    let mut vec = match address {
        Address::Ipv4(v4addr) => {
            let mut vec = Vec::with_capacity(7);
            vec.push(ADDR_TYPE_IPV4);
            vec.extend_from_slice(&v4addr.octets());
            vec
        }
        Address::Ipv6(v6addr) => {
            let mut vec = Vec::with_capacity(19);
            vec.push(ADDR_TYPE_IPV6);
            vec.extend_from_slice(&v6addr.octets());
            vec
        }
        Address::Hostname(domain_name) => write_domain(domain_name)?,
    };

    vec.push((port >> 8) as u8);
    vec.push((port & 0xff) as u8);
    Ok(vec)
}
fn write_domain(domain_name: &str) -> io::Result<Vec<u8>> {
    let domain_name_bytes = domain_name.as_bytes();
    let length = u8::try_from(domain_name_bytes.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS hostname exceeds 255 bytes",
        )
    })?;
    let mut vec = Vec::with_capacity(4 + domain_name_bytes.len());
    vec.push(ADDR_TYPE_DOMAIN_NAME);
    vec.push(length);
    vec.extend_from_slice(domain_name_bytes);
    Ok(vec)
}
