use super::{Endpoints, TcpStream, invalid, io};
use std::net::{IpAddr, SocketAddr};
use tokio::io::AsyncReadExt;

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const MAX_BODY: usize = 4096;
const LOCAL: u8 = 0x20;
const PROXY: u8 = 0x21;
const TCP4: u8 = 0x11;
const TCP6: u8 = 0x21;

pub(super) async fn read(socket: &mut TcpStream, local: Endpoints) -> io::Result<Endpoints> {
    let mut header = [0; 10];
    socket.read_exact(&mut header).await?;
    let size = usize::from(u16::from_be_bytes([header[8], header[9]]));
    if header[..6] != SIGNATURE[6..] || size > MAX_BODY {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    socket.read_exact(&mut body).await?;
    match (header[6], header[7]) {
        (LOCAL, _) => Ok(local),
        (PROXY, TCP4) => addresses::<4>(&body),
        (PROXY, TCP6) => addresses::<16>(&body),
        _ => Err(invalid()),
    }
}

fn addresses<const N: usize>(body: &[u8]) -> io::Result<Endpoints>
where
    IpAddr: From<[u8; N]>,
{
    let (source, tail) = body.split_first_chunk::<N>().ok_or_else(invalid)?;
    let (destination, tail) = tail.split_first_chunk::<N>().ok_or_else(invalid)?;
    let (ports, tlvs) = tail.split_first_chunk::<4>().ok_or_else(invalid)?;
    check_tlvs(tlvs)?;
    let src_port = u16::from_be_bytes([ports[0], ports[1]]);
    let dst_port = u16::from_be_bytes([ports[2], ports[3]]);
    Ok(Endpoints {
        source: SocketAddr::new(IpAddr::from(*source), src_port),
        destination: SocketAddr::new(IpAddr::from(*destination), dst_port),
    })
}

// Extensions carry no authority here, even when they describe TLS or SNI.
fn check_tlvs(mut tail: &[u8]) -> io::Result<()> {
    while !tail.is_empty() {
        let (header, bytes) = tail.split_first_chunk::<3>().ok_or_else(invalid)?;
        let size = usize::from(u16::from_be_bytes([header[1], header[2]]));
        tail = bytes.get(size..).ok_or_else(invalid)?;
    }
    Ok(())
}

pub(super) fn encode(pair: Endpoints) -> Vec<u8> {
    let (family, size) = if pair.source.is_ipv4() {
        (TCP4, 12)
    } else {
        (TCP6, 36)
    };
    let mut bytes = Vec::with_capacity(16 + usize::from(size));
    bytes.extend_from_slice(SIGNATURE);
    bytes.extend_from_slice(&[PROXY, family, 0, size]);
    for ip in [pair.source.ip(), pair.destination.ip()] {
        match ip {
            IpAddr::V4(ip) => bytes.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => bytes.extend_from_slice(&ip.octets()),
        }
    }
    bytes.extend_from_slice(&pair.source.port().to_be_bytes());
    bytes.extend_from_slice(&pair.destination.port().to_be_bytes());
    bytes
}
