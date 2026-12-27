//! SOCKS5 UDP relay implementation.
//!
//! This module provides UDP relay functionality for SOCKS5 UDP ASSOCIATE.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::ready;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::address::{Address, NetLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadTargetedMessage, AsyncShutdownMessage,
    AsyncTargetedMessageStream, AsyncWriteSourcedMessage,
};
use crate::socks_handler::{ADDR_TYPE_DOMAIN_NAME, ADDR_TYPE_IPV4, ADDR_TYPE_IPV6};

/// Common SOCKS5 UDP header prefix: RSV(2) + FRAG(1) + ATYP(1).
const HEADER_PREFIX_SIZE: usize = 4;

/// Maximum UDP packet size
const MAX_UDP_SIZE: usize = 65535;

/// Parse a SOCKS5 UDP packet header, returning the target location and payload slice.
///
/// Packet format:
/// ```text
/// +------+------+------+----------+----------+----------+
/// | RSV  | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
/// +------+------+------+----------+----------+----------+
/// |  2   |  1   |  1   | Variable |    2     | Variable |
/// +------+------+------+----------+----------+----------+
/// ```
pub fn parse_socks5_udp_packet(data: &[u8]) -> std::io::Result<(NetLocation, &[u8])> {
    validate_prefix(data)?;
    let atyp = data[3];
    let (address, header_len) = match atyp {
        ADDR_TYPE_IPV4 => ipv4(data)?,
        ADDR_TYPE_IPV6 => ipv6(data)?,
        ADDR_TYPE_DOMAIN_NAME => domain(data)?,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown SOCKS5 address type: {}", atyp),
            ));
        }
    };

    Ok((address, &data[header_len..]))
}
fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
}
fn validate_prefix(data: &[u8]) -> std::io::Result<()> {
    if data.len() < HEADER_PREFIX_SIZE {
        return Err(invalid(format!(
            "SOCKS5 UDP packet too short: {} bytes",
            data.len()
        )));
    }
    if data[0] != 0 || data[1] != 0 {
        return Err(invalid("SOCKS5 UDP packet has non-zero reserved bytes"));
    }
    let frag = data[2];
    if frag != 0 {
        return Err(invalid(format!(
            "SOCKS5 UDP fragmentation not supported (frag={frag})"
        )));
    }
    Ok(())
}
fn ipv4(data: &[u8]) -> std::io::Result<(NetLocation, usize)> {
    // 4 bytes for IPv4 + 2 bytes for port
    if data.len() < 4 + 4 + 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SOCKS5 UDP packet too short for IPv4 address",
        ));
    }
    let addr = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
    let port = u16::from_be_bytes([data[8], data[9]]);
    Ok((NetLocation::new(Address::Ipv4(addr), port), 10))
}
fn ipv6(data: &[u8]) -> std::io::Result<(NetLocation, usize)> {
    // 16 bytes for IPv6 + 2 bytes for port
    if data.len() < 4 + 16 + 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SOCKS5 UDP packet too short for IPv6 address",
        ));
    }
    let octets: [u8; 16] = data[4..20].try_into().unwrap();
    let addr = Ipv6Addr::from(octets);
    let port = u16::from_be_bytes([data[20], data[21]]);
    Ok((NetLocation::new(Address::Ipv6(addr), port), 22))
}
fn domain(data: &[u8]) -> std::io::Result<(NetLocation, usize)> {
    let domain_len = domain_length(data)?;
    let header_len = 4 + 1 + domain_len + 2;
    if data.len() < header_len {
        return Err(invalid(format!(
            "SOCKS5 UDP packet too short for domain (need {}, have {})",
            header_len,
            data.len()
        )));
    }
    let domain = std::str::from_utf8(&data[5..5 + domain_len])
        .map_err(|e| invalid(format!("Invalid UTF-8 in domain name: {e}")))?;
    let port_offset = 5 + domain_len;
    let port = u16::from_be_bytes([data[port_offset], data[port_offset + 1]]);
    Ok((
        NetLocation::new(Address::Hostname(domain.to_string()), port),
        header_len,
    ))
}

fn domain_length(data: &[u8]) -> std::io::Result<usize> {
    let domain_len = data
        .get(4)
        .copied()
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("SOCKS5 UDP packet has a missing or empty domain name"))?;
    Ok(usize::from(domain_len))
}

/// Encode a SOCKS5 UDP packet with the given source address and payload.
///
/// Replaces the output with the complete packet ready to send to the client.
pub fn encode_socks5_udp_packet(source: &NetLocation, payload: &[u8], packet: &mut Vec<u8>) {
    let (address, port) = source.components();

    let addr_size = match address {
        Address::Ipv4(_) => 1 + 4,               // ATYP + 4 bytes
        Address::Ipv6(_) => 1 + 16,              // ATYP + 16 bytes
        Address::Hostname(h) => 1 + 1 + h.len(), // ATYP + len + domain
    };
    let header_size = 2 + 1 + addr_size + 2; // RSV + FRAG + addr + PORT
    packet.clear();
    packet.reserve(header_size + payload.len());

    packet.extend_from_slice(&[0, 0, 0]); // RSV + FRAG

    encode_address(address, packet);

    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
}

fn encode_address(address: &Address, packet: &mut Vec<u8>) {
    match address {
        Address::Ipv4(addr) => {
            packet.push(ADDR_TYPE_IPV4);
            packet.extend_from_slice(&addr.octets());
        }
        Address::Ipv6(addr) => {
            packet.push(ADDR_TYPE_IPV6);
            packet.extend_from_slice(&addr.octets());
        }
        Address::Hostname(domain) => {
            packet.push(ADDR_TYPE_DOMAIN_NAME);
            packet.push(domain.len() as u8);
            packet.extend_from_slice(domain.as_bytes());
        }
    }
}

/// SOCKS5 UDP relay stream.
///
/// This stream wraps a UDP socket and handles SOCKS5 UDP packet framing.
/// It implements `AsyncTargetedMessageStream` for use with the proxy chain.
///
/// - Reading: Receives SOCKS5-framed UDP packets from the client, parses the header,
///   and returns the payload with the target address.
/// - Writing: Takes a payload and source address, encodes it as a SOCKS5 UDP packet,
///   and sends it to the client.
pub struct Socks5UdpRelayStream {
    socket: Arc<UdpSocket>,
    expected_client_host: SocketAddr,
    /// The client's UDP address, learned from the first valid packet from the control peer.
    client_addr: Option<SocketAddr>,
    /// Receiver for incoming packets from the socket reader task.
    receiver: mpsc::Receiver<Datagram>,
    /// Handle to the socket reader task.
    reader_task: Option<tokio::task::JoinHandle<()>>,
    write_buf: Vec<u8>,
}

impl Socks5UdpRelayStream {
    /// Create a new SOCKS5 UDP relay stream.
    ///
    /// # Arguments
    /// * `socket` - The bound UDP socket for the relay
    /// * `control_peer` - The TCP control connection's peer address
    pub fn new(socket: UdpSocket, control_peer: SocketAddr) -> Self {
        let mut expected_client_host = canonical_client_addr(control_peer);
        expected_client_host.set_port(0);
        let socket = Arc::new(socket);
        let local_addr = socket.local_addr().ok();
        log::debug!(
            "SOCKS5 UDP relay: creating Socks5UdpRelayStream at {:?}",
            local_addr
        );
        let (tx, rx) = mpsc::channel(64);
        let reader_task = tokio::spawn(read_packets(socket.clone(), tx));

        Self {
            socket,
            expected_client_host,
            client_addr: None,
            receiver: rx,
            reader_task: Some(reader_task),
            write_buf: Vec::new(),
        }
    }

    fn accepts_client(&self, source: SocketAddr) -> bool {
        let mut source = canonical_client_addr(source);
        if let Some(client) = self.client_addr {
            return source == canonical_client_addr(client);
        }
        source.set_port(0);
        source == self.expected_client_host
    }
}
type Datagram = (Box<[u8]>, SocketAddr);
async fn read_packets(recv_socket: Arc<UdpSocket>, tx: mpsc::Sender<Datagram>) {
    let mut buf = vec![0u8; MAX_UDP_SIZE];
    loop {
        match recv_socket.recv_from(&mut buf).await {
            Ok((n, from_addr)) => {
                log::debug!("SOCKS5 UDP relay: received {} bytes from {}", n, from_addr);
                let packet = buf[..n].to_vec().into_boxed_slice();
                if tx.send((packet, from_addr)).await.is_err() {
                    // Channel closed, stop reading
                    log::debug!("SOCKS5 UDP relay: channel closed, stopping reader");
                    break;
                }
            }
            Err(e) => {
                log::debug!("SOCKS5 UDP relay recv error: {}", e);
                break;
            }
        }
    }
}
fn canonical_client_addr(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    if let SocketAddr::V6(address) = &mut address {
        address.set_flowinfo(0);
    }
    address
}

impl AsyncReadTargetedMessage for Socks5UdpRelayStream {
    fn targeted_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<NetLocation>> {
        let this = self.get_mut();

        let Some((packet, from_addr)) = ready!(Pin::new(&mut this.receiver).poll_recv(cx)) else {
            log::debug!("SOCKS5 UDP relay: channel closed (receiver got None)");
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "UDP relay channel closed",
            )));
        };
        if !this.accepts_client(from_addr) {
            log::debug!("SOCKS5 UDP relay: ignoring packet from {}", from_addr);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.accept_packet(cx, buf, from_addr, &packet)
    }
}
impl Socks5UdpRelayStream {
    fn accept_packet(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        from_addr: SocketAddr,
        packet: &[u8],
    ) -> Poll<std::io::Result<NetLocation>> {
        match parse_socks5_udp_packet(packet) {
            Ok((target, payload)) => {
                log::debug!(
                    "SOCKS5 UDP relay: parsed packet, target={}, payload_len={}",
                    target,
                    payload.len()
                );
                copy_payload(payload, buf)?;
                self.client_addr = Some(from_addr);
                Poll::Ready(Ok(target))
            }
            Err(e) => {
                log::debug!("SOCKS5 UDP relay: failed to parse packet: {}", e);
                // Try to get another packet
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    fn write_packet(&mut self, source: &NetLocation, buf: &[u8], client_addr: SocketAddr) {
        // Handle IPv4-mapped IPv6 addresses (::ffff:w.x.y.z) by converting back to IPv4.
        let address = match source.address() {
            Address::Ipv6(v6) if v6.to_ipv4_mapped().is_some() => {
                Address::Ipv4(v6.to_ipv4_mapped().unwrap())
            }
            address => address.clone(),
        };
        let source_location = NetLocation::new(address, source.port());
        encode_socks5_udp_packet(&source_location, buf, &mut self.write_buf);

        log::debug!(
            "SOCKS5 UDP relay: sending {} byte response from {} to client {}",
            self.write_buf.len(),
            source_location,
            client_addr
        );
    }
}
fn copy_payload(payload: &[u8], buf: &mut ReadBuf<'_>) -> std::io::Result<()> {
    if payload.len() > buf.remaining() {
        return Err(invalid(format!(
            "UDP payload too large: {} > {}",
            payload.len(),
            buf.remaining()
        )));
    }
    buf.put_slice(payload);
    Ok(())
}
impl AsyncWriteSourcedMessage for Socks5UdpRelayStream {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        source: &NetLocation,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        let client_addr = match this.client_addr {
            Some(addr) => addr,
            None => {
                log::debug!("SOCKS5 UDP relay: cannot write, no client address learned yet");
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "No client address learned yet",
                )));
            }
        };

        this.write_packet(source, buf, client_addr);

        ready!(this.socket.poll_send_to(cx, &this.write_buf, client_addr))?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for Socks5UdpRelayStream {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        // UDP doesn't need flushing
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for Socks5UdpRelayStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(handle) = this.reader_task.take() {
            handle.abort();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for Socks5UdpRelayStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncTargetedMessageStream for Socks5UdpRelayStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.client_addr
    }
}

impl Drop for Socks5UdpRelayStream {
    fn drop(&mut self) {
        if let Some(reader) = self.reader_task.take() {
            reader.abort();
        }
    }
}

#[cfg(test)]
mod tests;
