//! Packet-address stream implementation shared by UoT V1/V2 non-connect and h2mux.
//!
//! Frame format:
//! ```text
//! | ATYP | address  | port  | length | data     |
//! | u8   | variable | u16be | u16be  | variable |
//! ```
//!
//! The address serializer depends on the transport:
//! - UoT V1 and V2 non-connect use sing `AddrParser`
//! - h2mux `packet_addr` uses SOCKS-style `SocksaddrSerializer`

use std::pin::Pin;
use std::task::{Context, Poll};

use futures::ready;
use tokio::io::ReadBuf;

use super::socks_addr::{parse_socks_packet_address, write_socks_packet_address};
use super::uot_common::{parse_uot_address, write_uot_address};
use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadTargetedMessage, AsyncShutdownMessage, AsyncStream,
    AsyncTargetedMessageStream, AsyncWriteSourcedMessage,
};
use crate::slide_buffer::SlideBuffer;
use crate::util::allocate_vec;

/// Buffer size for reading and writing packet-address frames.
const BUFFER_SIZE: usize = u16::MAX as usize + 1 + 1 + u8::MAX as usize + 2 + 2;

type ParseFn = fn(&[u8]) -> std::io::Result<Option<(NetLocation, usize)>>;

type WriteAddress = fn(&mut [u8], &NetLocation) -> std::io::Result<usize>;
type ParsedFrame = (NetLocation, usize, usize);

struct AddressCodec {
    parse: ParseFn,
    write: WriteAddress,
}

const UOT_ADDR_CODEC: AddressCodec = AddressCodec {
    parse: parse_uot_address,
    write: write_uot_address,
};

const SOCKS_ADDR_CODEC: AddressCodec = AddressCodec {
    parse: parse_socks_packet_address,
    write: write_socks_packet_address,
};

/// Packet-address stream for multi-destination UDP transports.
pub struct PacketAddrStream<S> {
    stream: S,
    codec: &'static AddressCodec,

    /// Buffer for reading - accumulates bytes until we have a complete packet
    read_buf: SlideBuffer,

    /// Buffer for writing - holds a complete packet before sending (boxed to avoid stack overflow)
    write_buf: Box<[u8]>,
    write_buf_len: usize,
    write_buf_sent: usize,

    is_eof: bool,
}

impl<S: AsyncStream> PacketAddrStream<S> {
    fn new_with_codec(stream: S, codec: &'static AddressCodec) -> Self {
        Self {
            stream,
            codec,
            read_buf: SlideBuffer::new(BUFFER_SIZE),
            write_buf: allocate_vec(BUFFER_SIZE).into_boxed_slice(),
            write_buf_len: 0,
            write_buf_sent: 0,
            is_eof: false,
        }
    }

    /// Create a stream that uses sing UoT `AddrParser` packet addresses.
    pub fn new_uot(stream: S) -> Self {
        Self::new_with_codec(stream, &UOT_ADDR_CODEC)
    }

    /// Create a stream that uses sing-mux SOCKS packet addresses.
    pub fn new_socks(stream: S) -> Self {
        Self::new_with_codec(stream, &SOCKS_ADDR_CODEC)
    }

    /// Feed initial data that was read before the stream was created.
    /// This is needed when a higher-level handshake leaves packet bytes buffered.
    pub fn feed_initial_data(&mut self, data: &[u8]) {
        if !data.is_empty() {
            let len = data.len().min(self.read_buf.remaining_capacity());
            self.read_buf.extend_from_slice(&data[..len]);
        }
    }

    /// Try to parse a complete packet-address frame from the read buffer.
    /// Returns Ok(Some((location, payload_start, payload_len))) if a complete packet is available.
    /// Returns Ok(None) if more data is needed.
    /// Returns Err if the data is malformed (unknown ATYP, invalid UTF-8, etc).
    #[inline]
    fn try_parse_packet(&self) -> std::io::Result<Option<ParsedFrame>> {
        let data = self.read_buf.as_slice();

        let Some((location, addr_len)) = (self.codec.parse)(data)? else {
            return Ok(None);
        };
        if data.len() < addr_len + 2 {
            return Ok(None);
        }

        let payload_len = u16::from_be_bytes([data[addr_len], data[addr_len + 1]]) as usize;
        let payload_start = addr_len + 2;
        let total_len = payload_start + payload_len;

        if data.len() < total_len {
            return Ok(None);
        }

        Ok(Some((location, payload_start, payload_len)))
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.read_buf.maybe_compact(4096);
        if self.read_buf.remaining_capacity() == 0 {
            self.read_buf.compact();
        }
        if self.read_buf.remaining_capacity() == 0 {
            return Poll::Ready(Err(std::io::Error::other(
                "packet-address read buffer full but no complete packet",
            )));
        }
        let mut read_buf = ReadBuf::new(self.read_buf.write_slice());
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read_buf))?;
        let n = read_buf.filled().len();
        if n == 0 {
            self.is_eof = true;
        } else {
            self.read_buf.advance_write(n);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let frame = &self.write_buf[..self.write_buf_len];
        ready!(drain_frame(
            &mut self.stream,
            cx,
            frame,
            &mut self.write_buf_sent
        ))?;
        self.write_buf_len = 0;
        self.write_buf_sent = 0;
        Poll::Ready(Ok(()))
    }
}

fn drain_frame<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    cx: &mut Context<'_>,
    frame: &[u8],
    sent: &mut usize,
) -> Poll<std::io::Result<()>> {
    while *sent < frame.len() {
        let written = ready!(Pin::new(&mut *stream).poll_write(cx, &frame[*sent..]))?;
        if written == 0 {
            return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
        }
        *sent += written;
    }
    Poll::Ready(Ok(()))
}

impl<S: AsyncStream> AsyncReadTargetedMessage for PacketAddrStream<S> {
    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<NetLocation>> {
        let this = self.get_mut();

        while !this.is_eof {
            if let Some((location, start, len)) = this.try_parse_packet()? {
                buf.put_slice(&this.read_buf.as_slice()[start..start + len]);
                this.read_buf.consume(start + len);
                log::trace!("PacketAddrStream: parsed packet, payload_len={len}");
                return Poll::Ready(Ok(location));
            }
            log::trace!(
                "PacketAddrStream: incomplete packet, buf_len={}",
                this.read_buf.len()
            );
            ready!(this.poll_fill(cx))?;
        }
        Poll::Ready(Ok(NetLocation::UNSPECIFIED))
    }
}

impl<S: AsyncStream> AsyncWriteSourcedMessage for PacketAddrStream<S> {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        source: &NetLocation,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        ready!(this.poll_drain(cx))?;
        let offset = (this.codec.write)(&mut this.write_buf, source)?;
        let total_len = offset + 2 + buf.len();

        if buf.len() > u16::MAX as usize || total_len > this.write_buf.len() {
            return Poll::Ready(Err(std::io::Error::other(format!(
                "packet-address frame too large: {total_len} > {}",
                this.write_buf.len()
            ))));
        }

        let len_bytes = (buf.len() as u16).to_be_bytes();
        this.write_buf[offset..offset + 2].copy_from_slice(&len_bytes);
        let data_start = offset + 2;
        this.write_buf[data_start..data_start + buf.len()].copy_from_slice(buf);
        this.write_buf_len = data_start + buf.len();

        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncStream> AsyncFlushMessage for PacketAddrStream<S> {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }
}

impl<S: AsyncStream> AsyncShutdownMessage for PacketAddrStream<S> {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();
        ready!(Pin::new(&mut this).poll_flush_message(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncPing for PacketAddrStream<S> {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl<S: AsyncStream> AsyncTargetedMessageStream for PacketAddrStream<S> {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr()
    }
}

pub type UotV1ServerStream<S> = PacketAddrStream<S>;
pub type SocksPacketAddrStream<S> = PacketAddrStream<S>;

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::Ipv4Addr;
    use std::pin::Pin;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[tokio::test]
    async fn stalled_frame_reports_write_zero_after_partial_progress() {
        let mut bytes = [0; 1];
        let mut writer = std::io::Cursor::new(&mut bytes[..]);
        let mut sent = 0;
        let result = poll_fn(|cx| drain_frame(&mut writer, cx, b"ab", &mut sent)).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(sent, 1);
    }

    async fn tcp_pair() -> std::io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let accept = listener.accept();
        let connect = TcpStream::connect(addr);
        let ((server, _), client) = tokio::try_join!(accept, connect)?;
        Ok((client, server))
    }

    async fn read_packet<S: AsyncStream>(
        stream: &mut PacketAddrStream<S>,
    ) -> std::io::Result<(NetLocation, Vec<u8>)> {
        let mut payload = vec![0u8; u16::MAX as usize];
        let mut read_buf = ReadBuf::new(&mut payload);
        let location =
            poll_fn(|cx| Pin::new(&mut *stream).poll_read_targeted_message(cx, &mut read_buf))
                .await?;
        Ok((location, read_buf.filled().to_vec()))
    }

    async fn write_packet<S: AsyncStream>(
        stream: &mut PacketAddrStream<S>,
        payload: &[u8],
        source: &NetLocation,
    ) -> std::io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *stream).poll_write_sourced_message(cx, payload, source))
            .await?;
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await
    }

    fn encode_packet(write_addr: WriteAddress, addr: &NetLocation, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; BUFFER_SIZE];
        let addr_len = write_addr(&mut frame, addr).unwrap();
        frame[addr_len..addr_len + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        frame[addr_len + 2..addr_len + 2 + payload.len()].copy_from_slice(payload);
        frame.truncate(addr_len + 2 + payload.len());
        frame
    }

    #[tokio::test]
    async fn coalesced_small_frame_does_not_starve_maximum_frame() {
        for codec in [&UOT_ADDR_CODEC, &SOCKS_ADDR_CODEC] {
            let source = NetLocation::new(crate::address::Address::Hostname("h".repeat(255)), 9001);
            let payload = vec![7; u16::MAX as usize];
            let mut frames = encode_packet(codec.write, &NetLocation::UNSPECIFIED, b"first");
            frames.extend_from_slice(&encode_packet(codec.write, &source, &payload));
            let (left, mut right) = tcp_pair().await.unwrap();
            let mut reader = PacketAddrStream::new_with_codec(left, codec);
            reader.feed_initial_data(&frames[..BUFFER_SIZE]);
            right.write_all(&frames[BUFFER_SIZE..]).await.unwrap();
            assert_eq!(read_packet(&mut reader).await.unwrap().1, b"first");
            assert_eq!(read_packet(&mut reader).await.unwrap(), (source, payload));
        }
    }

    #[tokio::test]
    async fn maximum_payload_with_hostname_overhead_roundtrips() {
        for codec in [&UOT_ADDR_CODEC, &SOCKS_ADDR_CODEC] {
            let source = NetLocation::new(crate::address::Address::Hostname("h".repeat(255)), 9001);
            let payload = vec![7; u16::MAX as usize];
            let (left, right) = tcp_pair().await.unwrap();
            let mut writer = PacketAddrStream::new_with_codec(left, codec);
            let mut reader = PacketAddrStream::new_with_codec(right, codec);
            let (write, read) = tokio::join!(
                write_packet(&mut writer, &payload, &source),
                read_packet(&mut reader)
            );
            write.unwrap();
            assert_eq!(read.unwrap(), (source.clone(), payload));
            let error = poll_fn(|cx| {
                Pin::new(&mut writer).poll_write_sourced_message(cx, &vec![0; 65536], &source)
            })
            .await;
            assert!(error.is_err());
        }
    }

    #[tokio::test]
    async fn partial_packet_diagnostics_omit_payload_and_address() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(198, 51, 100, 10).into(), 4444);
        let frame = encode_packet(write_uot_address, &source, b"private");
        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);
        let (prefix, rest) = frame.split_at(frame.len() - 1);
        stream.feed_initial_data(prefix);
        server.write_all(rest).await.unwrap();
        let capture = crate::logging::test_capture::Capture::new();
        assert_eq!(read_packet(&mut stream).await.unwrap().1, b"private");
        let logs = capture.finish();
        assert!(!logs.contains("198.51.100.10"));
        assert!(!logs.contains(&format!("{prefix:02x?}")));
        assert!(!logs.contains("privat"));
    }

    #[tokio::test]
    async fn test_new_uot_reads_uot_packets() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(198, 51, 100, 10).into(), 4444);
        let payload = b"uot payload";
        let frame = encode_packet(write_uot_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let (location, read_payload) = read_packet(&mut stream).await.unwrap();
        writer.await.unwrap();

        assert_eq!(location, source);
        assert_eq!(read_payload, payload);
    }

    #[tokio::test]
    async fn test_new_socks_reads_socks_packets() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(203, 0, 113, 20).into(), 5353);
        let payload = b"socks payload";
        let frame = encode_packet(write_socks_packet_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let (location, read_payload) = read_packet(&mut stream).await.unwrap();
        writer.await.unwrap();

        assert_eq!(location, source);
        assert_eq!(read_payload, payload);
    }

    #[tokio::test]
    async fn test_new_uot_rejects_socks_packets() {
        let payload = b"wrong codec";
        let hostname = b"example.com";
        let mut frame = vec![0x03, hostname.len() as u8];
        frame.extend_from_slice(hostname);
        frame.extend_from_slice(&7000u16.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let err = read_packet(&mut stream).await.unwrap_err();
        writer.await.unwrap();

        assert!(err.to_string().contains("unknown UoT ATYP: 3"));
    }

    #[tokio::test]
    async fn test_new_socks_rejects_uot_packets() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(198, 51, 100, 11).into(), 7001);
        let frame = encode_packet(write_uot_address, &source, b"wrong codec");

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let err = read_packet(&mut stream).await.unwrap_err();
        writer.await.unwrap();

        assert!(err.to_string().contains("unknown SOCKS packet ATYP: 0"));
    }

    #[tokio::test]
    async fn test_new_socks_writes_socks_packets() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(203, 0, 113, 22).into(), 9000);
        let payload = b"write socks";
        let expected = encode_packet(write_socks_packet_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        write_packet(&mut stream, payload, &source).await.unwrap();

        let mut actual = vec![0u8; expected.len()];
        server.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_new_uot_writes_uot_packets() {
        let source = NetLocation::from_ip_addr(Ipv4Addr::new(198, 51, 100, 12).into(), 9001);
        let payload = b"write uot";
        let expected = encode_packet(write_uot_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        write_packet(&mut stream, payload, &source).await.unwrap();

        let mut actual = vec![0u8; expected.len()];
        server.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }
}
