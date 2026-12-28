use super::{Endpoints, TcpStream, invalid, io};
use std::net::SocketAddr;
use tokio::io::AsyncReadExt;

// The 107-byte wire limit includes "PROXY " (already consumed) and CRLF.
const MAX_REMAINING: usize = 107 - 6;

pub(super) async fn read(socket: &mut TcpStream, local: Endpoints) -> io::Result<Endpoints> {
    let mut buffer = [0; MAX_REMAINING];
    let mut used = 0;
    while used < buffer.len() {
        let n = socket.peek(&mut buffer[used..]).await?;
        if n == 0 {
            return Err(invalid());
        }
        let end = buffer[used..used + n].iter().position(|&b| b == b'\n');
        let next = used + end.map_or(n, |i| i + 1);
        socket.read_exact(&mut buffer[used..next]).await?;
        used = next;
        if end.is_some() {
            return parse(&buffer[..used], local);
        }
    }
    Err(invalid())
}

fn parse(line: &[u8], local: Endpoints) -> io::Result<Endpoints> {
    let line = line.strip_suffix(b"\r\n").ok_or_else(invalid)?;
    if !line.is_ascii() || line.contains(&b'\r') {
        return Err(invalid());
    }
    let mut fields = std::str::from_utf8(line).map_err(|_| invalid())?.split(' ');
    let ipv4 = match fields.next() {
        Some("UNKNOWN") => return Ok(local),
        Some("TCP4") => true,
        Some("TCP6") => false,
        _ => return Err(invalid()),
    };
    addresses(fields, ipv4)
}

fn addresses(mut fields: std::str::Split<'_, char>, ipv4: bool) -> io::Result<Endpoints> {
    let mut next = || fields.next().ok_or_else(invalid);
    let source = next()?;
    let destination = next()?;
    let source = address(source, next()?, ipv4)?;
    let destination = address(destination, next()?, ipv4)?;
    if fields.next().is_some() {
        return Err(invalid());
    }
    Ok(Endpoints {
        source,
        destination,
    })
}

fn address(ip: &str, port: &str, ipv4: bool) -> io::Result<SocketAddr> {
    let ip: std::net::IpAddr = ip.parse().map_err(|_| invalid())?;
    if ip.is_ipv4() != ipv4 || port.starts_with('+') || (port.starts_with('0') && port.len() > 1) {
        return Err(invalid());
    }
    let port = port.parse().map_err(|_| invalid())?;
    Ok(SocketAddr::new(ip, port))
}

pub(super) fn encode(pair: Endpoints) -> Vec<u8> {
    let family = if pair.source.is_ipv4() {
        "TCP4"
    } else {
        "TCP6"
    };
    format!(
        "PROXY {family} {} {} {} {}\r\n",
        pair.source.ip(),
        pair.destination.ip(),
        pair.source.port(),
        pair.destination.port()
    )
    .into_bytes()
}
