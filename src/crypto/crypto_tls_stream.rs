//! Owns TLS input, handshake state, and output across protocol transitions.

use bytes::{Buf, Bytes};
use futures::ready;
use std::io::{self, BufRead, Write};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::TlsConnection;
use super::tls_deframer::TlsDeframer;
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::sync_adapter::{SyncReadAdapter, SyncWriteAdapter};

/// Select before any handshake input reaches the crypto backend.
#[derive(Clone, Copy)]
pub enum TlsReadMode {
    Stream,
    PreserveRecords,
}

enum TlsInput {
    Stream,
    Records {
        deframer: TlsDeframer,
        preserve: bool,
    },
    Raw(Bytes),
}

/// TLS connection state machine (mirrors tokio-rustls TlsState)
///
/// Tracks read and write shutdown states independently to handle
/// half-closed connections correctly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsState {
    /// Normal operation - both read and write are open
    Stream,
    /// Read side has been shut down (received close_notify or EOF)
    ReadShutdown,
    /// Write side has been shut down (sent close_notify)
    WriteShutdown,
    /// Both sides have been shut down
    FullyShutdown,
}

impl TlsState {
    /// Transition to read shutdown state
    #[inline]
    pub fn shutdown_read(&mut self) {
        *self = match *self {
            Self::WriteShutdown | Self::FullyShutdown => Self::FullyShutdown,
            _ => Self::ReadShutdown,
        };
    }

    /// Transition to write shutdown state
    #[inline]
    pub fn shutdown_write(&mut self) {
        *self = match *self {
            Self::ReadShutdown | Self::FullyShutdown => Self::FullyShutdown,
            _ => Self::WriteShutdown,
        };
    }

    /// Check if the connection is readable
    #[inline]
    pub fn readable(&self) -> bool {
        !matches!(*self, Self::ReadShutdown | Self::FullyShutdown)
    }

    /// Check if the connection is writeable
    #[inline]
    pub fn writeable(&self) -> bool {
        !matches!(*self, Self::WriteShutdown | Self::FullyShutdown)
    }
}

/// Writes may buffer output; callers must flush before waiting for a response.
/// Reads only drive input, except for best-effort fatal alerts.
pub struct CryptoTlsStream<IO> {
    io: IO,
    writer_waker: Option<Waker>,
    pub(super) session: TlsConnection,
    state: TlsState,
    need_flush: bool,
    input: TlsInput,
    write_raw: bool,
    raw_write_prefix: Option<Bytes>,
}

impl<IO: AsyncStream> CryptoTlsStream<IO> {
    pub async fn handshake(
        io: IO,
        session: TlsConnection,
        mode: TlsReadMode,
        preread: &[u8],
    ) -> io::Result<Self> {
        let preserve = matches!(mode, TlsReadMode::PreserveRecords);
        let input = if preserve || !preread.is_empty() {
            let mut deframer = TlsDeframer::new();
            deframer.feed(preread);
            TlsInput::Records { deframer, preserve }
        } else {
            TlsInput::Stream
        };
        let mut stream = Self::with_input(io, session, input);
        super::crypto_handshake::perform_crypto_handshake(&mut stream).await?;
        Ok(stream)
    }

    fn with_input(io: IO, session: TlsConnection, input: TlsInput) -> Self {
        Self {
            io,
            writer_waker: None,
            session,
            state: TlsState::Stream,
            need_flush: false,
            input,
            write_raw: false,
            raw_write_prefix: None,
        }
    }

    #[cfg(test)]
    pub fn new(io: IO, session: TlsConnection, deframer: Option<TlsDeframer>) -> Self {
        assert!(!session.is_handshaking());
        let input = match deframer {
            Some(deframer) => TlsInput::Records {
                deframer,
                preserve: true,
            },
            None => TlsInput::Stream,
        };
        Self::with_input(io, session, input)
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.session.alpn_protocol()
    }

    pub fn negotiated_group(&self) -> Option<rustls::NamedGroup> {
        self.session.negotiated_group()
    }

    pub fn is_reality(&self) -> bool {
        self.session.is_reality()
    }

    pub fn is_server(&self) -> bool {
        self.session.is_server()
    }

    pub fn is_client(&self) -> bool {
        self.session.is_client()
    }

    pub fn require_record_framing(&self) -> io::Result<()> {
        match self.input {
            TlsInput::Records { preserve: true, .. } => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vision requires record-preserving TLS input from handshake start",
            )),
        }
    }

    /// Once handoff is ruled out, drain seeded records without reading ahead, then
    /// return to allocation-free backend reads at the next buffered boundary.
    pub fn allow_streaming_reads(&mut self) {
        if let TlsInput::Records { preserve, .. } = &mut self.input {
            *preserve = false;
        }
        self.release_empty_deframer();
    }

    fn release_empty_deframer(&mut self) {
        if matches!(&self.input, TlsInput::Records { deframer, preserve: false }
            if deframer.pending_bytes() == 0)
        {
            self.input = TlsInput::Stream;
        }
    }

    fn take_plaintext(&mut self) -> io::Result<Vec<u8>> {
        let mut plaintext = Vec::new();
        let mut reader = self.session.reader();
        loop {
            match reader.fill_buf() {
                Ok([]) => break,
                Ok(bytes) => {
                    plaintext.extend_from_slice(bytes);
                    let len = bytes.len();
                    reader.consume(len);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(plaintext)
    }

    /// Session plaintext precedes the opaque transport tail, even if DIRECT was
    /// parsed from a small caller buffer in the middle of a decrypted record.
    pub fn start_raw_read(&mut self) -> io::Result<()> {
        self.require_record_framing()?;
        let mut pending = self.take_plaintext()?;
        let TlsInput::Records { deframer, .. } =
            std::mem::replace(&mut self.input, TlsInput::Stream)
        else {
            unreachable!()
        };
        pending.extend_from_slice(&deframer.into_remaining_data());
        self.input = TlsInput::Raw(pending.into());
        Ok(())
    }

    fn poll_write_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        match self.session.write_tls(&mut adapter) {
            Ok(n) => {
                self.need_flush |= n != 0;
                Poll::Ready(Ok(n))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    pub fn poll_drain_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.register_writer(cx);
        if !self.write_raw && self.state.writeable() {
            // Deferred KeyUpdate replies must not consume the next plaintext record's budget.
            // Failed sessions still need to drain accepted data and fatal alerts.
            let _ = self.session.writer().write(&[]);
        }
        self.poll_drain_tls_inner(cx)
    }

    // The fatal read-error path also drains output, without registering as the writer.
    fn poll_drain_tls_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The peer no longer accepts TLS records once this direction is raw.
        if let Some(prefix) = &mut self.raw_write_prefix {
            while !prefix.is_empty() {
                let written = ready!(Pin::new(&mut self.io).poll_write(cx, prefix))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                prefix.advance(written);
                self.need_flush = true;
            }
        } else if !self.write_raw {
            while self.session.wants_write() {
                if ready!(self.poll_write_tls(cx))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn register_writer(&mut self, cx: &Context<'_>) {
        match &mut self.writer_waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => self.writer_waker = Some(cx.waker().clone()),
        }
    }
}

mod read;
mod write;

impl<IO: AsyncStream> AsyncPing for CryptoTlsStream<IO> {
    fn supports_ping(&self) -> bool {
        self.io.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.register_writer(cx);
        let written = ready!(Pin::new(&mut self.io).poll_write_ping(cx))?;
        self.need_flush |= written;
        Poll::Ready(Ok(written))
    }
}

impl<IO: AsyncStream> AsyncStream for CryptoTlsStream<IO> {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.io.local_addr()
    }
    fn proxy_destination(&self) -> Option<std::net::SocketAddr> {
        self.io.proxy_destination()
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.io.peer_addr()
    }
    fn tls_alpn(&self) -> Option<&[u8]> {
        self.alpn_protocol()
    }
    fn tls_cipher_suite(&self) -> Option<rustls::SupportedCipherSuite> {
        self.session.negotiated_cipher_suite()
    }
    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&tokio::net::TcpStream> {
        if self.state != TlsState::Stream
            || !matches!(&self.input, TlsInput::Raw(pending) if pending.is_empty())
            || !self.write_raw
            || self.raw_write_prefix.is_some()
            || self.need_flush
        {
            return None;
        }
        self.io.plain_tcp()
    }
}

#[cfg(test)]
mod tests;
