use super::*;
/// Server stream variants - unified via enum
pub enum ServerStream {
    /// SOCKS5 UDP, Shadowsocks UoT, etc.
    Targeted(Box<dyn AsyncTargetedMessageStream>),
    /// XUDP (VLESS/VMess)
    Session(Box<dyn AsyncSessionMessageStream>),
}

impl ServerStream {
    pub(super) fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Targeted(stream) => stream.peer_addr(),
            Self::Session(stream) => stream.peer_addr(),
        }
    }
    pub(super) fn supports_hostname_source(&self) -> bool {
        match self {
            Self::Targeted(stream) => stream.supports_hostname_source(),
            Self::Session(_) => true,
        }
    }

    pub(super) fn eof_on_empty(&self) -> bool {
        match self {
            Self::Targeted(stream) => stream.targeted_eof_on_empty(),
            Self::Session(_) => true,
        }
    }
    pub(super) fn poll_read_message(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<InboundPacket>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream)
                .poll_read_targeted_message(cx, buf)
                .map_ok(|destination| InboundPacket {
                    destination,
                    session_id: 0,
                }),
            ServerStream::Session(stream) => Pin::new(stream)
                .poll_read_session_message(cx, buf)
                .map_ok(|(session_id, destination)| InboundPacket {
                    destination,
                    session_id,
                }),
        }
    }

    pub(super) fn poll_write_message(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        source: &NetLocation,
        session_id: MessageSessionId,
    ) -> Poll<io::Result<()>> {
        match self {
            ServerStream::Targeted(stream) => {
                Pin::new(stream).poll_write_sourced_message(cx, data, source)
            }
            ServerStream::Session(stream) => {
                Pin::new(stream).poll_write_session_message(cx, session_id, data, source)
            }
        }
    }

    pub(super) fn supports_ping(&self) -> bool {
        match self {
            ServerStream::Targeted(stream) => stream.supports_ping(),
            ServerStream::Session(stream) => stream.supports_ping(),
        }
    }

    pub(super) fn poll_write_ping(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream).poll_write_ping(cx),
            ServerStream::Session(stream) => Pin::new(stream).poll_write_ping(cx),
        }
    }

    pub(super) fn poll_flush_message(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream).poll_flush_message(cx),
            ServerStream::Session(stream) => Pin::new(stream).poll_flush_message(cx),
        }
    }

    pub(super) async fn shutdown_message(&mut self) -> io::Result<()> {
        match self {
            ServerStream::Targeted(stream) => stream.shutdown_message().await,
            ServerStream::Session(stream) => stream.shutdown_message().await,
        }
    }

    pub(super) fn take_closed_session(&mut self) -> Option<MessageSessionId> {
        match self {
            ServerStream::Targeted(_) => None,
            ServerStream::Session(stream) => stream.take_closed_session(),
        }
    }
}

impl std::fmt::Debug for ServerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerStream::Targeted(_) => f.debug_struct("Targeted").finish_non_exhaustive(),
            ServerStream::Session(_) => f.debug_struct("Session").finish_non_exhaustive(),
        }
    }
}
