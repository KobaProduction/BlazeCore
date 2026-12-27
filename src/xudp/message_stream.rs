// XUDP message stream - protocol-agnostic UDP session multiplexing
// Wraps any AsyncStream and provides XUDP frame encoding/decoding with session management
// Used by both VLESS and VMess protocols

use bytes::{Buf, BufMut, BytesMut};
use futures::ready;
use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadSessionMessage, AsyncSessionMessageStream,
    AsyncShutdownMessage, AsyncStream, AsyncWriteSessionMessage, MessageSessionId,
};

use super::frame::{FrameMetadata, FrameOption, SessionStatus, TargetNetwork};
use crate::resolver::{Resolver, ResolverCache};

pub(crate) const MAX_XUDP_ROUTES: usize = 1024;
type Incoming = (Vec<u8>, NetLocation, u16);
type Destination = (MessageSessionId, NetLocation);

pub struct XudpMessageStream {
    /// Underlying byte stream (VLESS VisionStream, VMess stream, or any TLS stream) that reads/writes raw XUDP frame bytes
    inner_stream: Box<dyn AsyncStream>,

    /// Read buffer for incoming XUDP frames
    read_buffer: BytesMut,

    /// Write buffer for outgoing XUDP frames
    write_buffer: BytesMut,

    next_route_id: MessageSessionId,

    /// Active protocol sessions and their independently routed destinations.
    wire_sessions: HashMap<u16, WireSession>,

    /// Translates router identities back to protocol session IDs and destinations.
    routes: HashMap<MessageSessionId, RoutedSession>,

    /// Route identities whose protocol session has ended.
    closed_routes: VecDeque<MessageSessionId>,

    /// Buffered incoming message that did not fit the caller's buffer.
    incoming_message: Option<Incoming>,
    resolver_cache: Option<ResolverCache>,

    /// EOF flag
    is_eof: bool,
}

struct WireSession {
    default_destination: NetLocation,
    routes: HashMap<NetLocation, MessageSessionId>,
}

struct RoutedSession {
    wire_session_id: u16,
    original_destination: NetLocation,
}

impl XudpMessageStream {
    pub fn new(inner_stream: Box<dyn AsyncStream>) -> Self {
        Self {
            inner_stream,
            read_buffer: BytesMut::with_capacity(65536),
            write_buffer: BytesMut::with_capacity(65536),
            next_route_id: 1,
            wire_sessions: HashMap::new(),
            routes: HashMap::new(),
            closed_routes: VecDeque::new(),
            incoming_message: None,
            resolver_cache: None,
            is_eof: false,
        }
    }

    pub(crate) fn with_legacy_resolution(mut self, resolver: Option<Arc<dyn Resolver>>) -> Self {
        self.resolver_cache = resolver.map(ResolverCache::new);
        self
    }

    fn poll_routing_destination(
        &mut self,
        cx: &mut Context<'_>,
        destination: &NetLocation,
    ) -> Poll<std::io::Result<NetLocation>> {
        if let Some(resolver) = &mut self.resolver_cache {
            let address = ready!(resolver.poll_resolve_location(cx, destination))?;
            Poll::Ready(Ok(NetLocation::from_ip_addr(address.ip(), address.port())))
        } else {
            Poll::Ready(Ok(destination.clone()))
        }
    }

    /// Feed initial unparsed data into the read buffer
    /// Used when protocol header parsing (VLESS/VMess) consumed data that belongs to XUDP frames
    pub fn feed_initial_read_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        log::debug!(
            "[XUDP] Feeding {} bytes of initial data to read buffer",
            data.len()
        );
        self.read_buffer.extend_from_slice(data);
        Ok(())
    }

    fn allocate_route_id(&mut self) -> std::io::Result<MessageSessionId> {
        let id = self.next_route_id;
        self.next_route_id = self.next_route_id.checked_add(1).ok_or_else(|| {
            std::io::Error::other("XUDP internal session identifier space exhausted")
        })?;
        Ok(id)
    }

    fn close_wire_session(&mut self, wire_session_id: u16) {
        let Some(session) = self.wire_sessions.remove(&wire_session_id) else {
            return;
        };
        for route_id in session.routes.into_values() {
            self.routes.remove(&route_id);
            self.closed_routes.push_back(route_id);
        }
    }

    fn start_wire_session(&mut self, wire_session_id: u16, destination: NetLocation) {
        self.close_wire_session(wire_session_id);
        self.wire_sessions.insert(
            wire_session_id,
            WireSession {
                default_destination: destination,
                routes: HashMap::new(),
            },
        );
    }

    fn get_or_create_route(
        &mut self,
        wire_session_id: u16,
        original_destination: &NetLocation,
    ) -> std::io::Result<Option<MessageSessionId>> {
        let Some(session) = self.wire_sessions.get(&wire_session_id) else {
            return Ok(None);
        };
        if let Some(route_id) = session.routes.get(original_destination) {
            return Ok(Some(*route_id));
        }
        if self.routes.len() >= MAX_XUDP_ROUTES {
            log::warn!(
                "[XUDP SESSION READ] Dropping packet for new destination {} after reaching the {}-route limit",
                original_destination,
                MAX_XUDP_ROUTES
            );
            return Ok(None);
        }

        self.insert_route(wire_session_id, original_destination)
            .map(Some)
    }

    fn insert_route(
        &mut self,
        wire_session_id: u16,
        original_destination: &NetLocation,
    ) -> std::io::Result<MessageSessionId> {
        let route_id = self.allocate_route_id()?;
        self.wire_sessions
            .get_mut(&wire_session_id)
            .expect("wire session disappeared during route allocation")
            .routes
            .insert(original_destination.clone(), route_id);
        self.routes.insert(
            route_id,
            RoutedSession {
                wire_session_id,
                original_destination: original_destination.clone(),
            },
        );
        Ok(route_id)
    }

    /// Try to decode one complete XUDP frame from the read buffer.
    ///
    /// This function must NOT consume any bytes from the buffer unless
    /// it successfully decodes a complete frame. Otherwise, partial frames would
    /// be lost when the function is called again with more data.
    ///
    /// Returns:
    ///   Ok(Some((data, destination, session_id))) - Successfully decoded a complete frame
    ///   Ok(None) - Buffer doesn't contain a complete frame yet (need more data)
    ///   Err(e) - Error during decoding
    fn try_decode_one_frame(&mut self) -> std::io::Result<Option<Incoming>> {
        loop {
            log::debug!(
                "[XUDP READ] Attempting to decode frame, buffer len: {}",
                self.read_buffer.len()
            );

            let Some((metadata, data)) = super::frame::decode_frame(&mut self.read_buffer)? else {
                return Ok(None);
            };
            let id = metadata.session_id;
            let Some(destination) = self.destination(metadata)? else {
                continue;
            };
            if data.is_empty() {
                continue;
            }

            Self::log_decoded(&data, &destination);
            return Ok(Some((data.to_vec(), destination, id)));
        }
    }

    fn log_decoded(data: &[u8], destination: &NetLocation) {
        log::debug!(
            "[XUDP READ] Decoded complete frame with {} bytes for destination {}",
            data.len(),
            destination
        );
    }
    fn destination(&mut self, metadata: FrameMetadata) -> std::io::Result<Option<NetLocation>> {
        log_metadata(&metadata);
        match metadata.status {
            SessionStatus::End => {
                self.close_wire_session(metadata.session_id);
                return Ok(None);
            }
            SessionStatus::KeepAlive => return Ok(None),
            _ => {}
        }
        validate_frame(&metadata)?;

        if metadata.status == SessionStatus::New {
            return self.start(metadata);
        }
        Ok(self.existing(metadata))
    }

    fn start(&mut self, metadata: FrameMetadata) -> std::io::Result<Option<NetLocation>> {
        let target = metadata.target.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "XUDP New frame is missing its destination",
            )
        })?;
        self.start_wire_session(metadata.session_id, target.clone());
        Ok(Some(target))
    }
    fn existing(&self, metadata: FrameMetadata) -> Option<NetLocation> {
        let Some(session) = self.wire_sessions.get(&metadata.session_id) else {
            log::warn!(
                "[XUDP READ] Ignoring data for unknown session {}",
                metadata.session_id
            );
            return None;
        };
        Some(
            metadata
                .target
                .unwrap_or_else(|| session.default_destination.clone()),
        )
    }
}
fn log_metadata(metadata: &FrameMetadata) {
    log::debug!(
        "[XUDP READ] Decoded frame: session_id={}, status={:?}, has_data={}, target={:?}, network={:?}",
        metadata.session_id,
        metadata.status,
        metadata.option.has_data(),
        metadata.target,
        metadata.network
    );
}
fn validate_frame(metadata: &FrameMetadata) -> std::io::Result<()> {
    if let Some(TargetNetwork::Tcp) = metadata.network {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "XUDP with TCP destinations is not supported. Only UDP destinations are supported.",
        ));
    }

    // Check for ERROR option bit - remote side is signaling an error
    if metadata.option.has_error() {
        log::error!(
            "[XUDP READ] Received frame with ERROR option set for session {}",
            metadata.session_id
        );
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "XUDP session closed by remote with error",
        ));
    }
    Ok(())
}

impl AsyncFlushMessage for XudpMessageStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        while !this.write_buffer.is_empty() {
            let n = ready!(Pin::new(&mut this.inner_stream).poll_write(cx, &this.write_buffer))?;
            this.write_buffer.advance(n);
        }

        Pin::new(&mut this.inner_stream).poll_flush(cx)
    }
}

impl AsyncShutdownMessage for XudpMessageStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_flush_message(cx))?;
        Pin::new(&mut self.get_mut().inner_stream).poll_shutdown(cx)
    }
}

impl AsyncPing for XudpMessageStream {
    fn supports_ping(&self) -> bool {
        self.inner_stream.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner_stream).poll_write_ping(cx)
    }
}

impl AsyncReadSessionMessage for XudpMessageStream {
    fn poll_read_session_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<(MessageSessionId, NetLocation)>> {
        let this = self.get_mut();

        if let Some(message) = this.incoming_message.take() {
            let message = this.check_capacity(message, buf.remaining())?;
            if let Some(result) = ready!(this.deliver(cx, buf, message))? {
                return Poll::Ready(Ok(result));
            }
        }
        loop {
            if this.is_eof {
                return Poll::Ready(Err(eof()));
            }
            let Some(message) = this.try_decode_one_frame()? else {
                ready!(this.poll_input(cx))?;
                continue;
            };
            if let Some(result) = ready!(this.deliver(cx, buf, message))? {
                return Poll::Ready(Ok(result));
            }
        }
    }

    fn take_closed_session(&mut self) -> Option<MessageSessionId> {
        self.closed_routes.pop_front()
    }
}
fn eof() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF reached")
}
impl XudpMessageStream {
    fn deliver(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        message: Incoming,
    ) -> Poll<std::io::Result<Option<Destination>>> {
        let Some(session_id) = self.get_or_create_route(message.2, &message.1)? else {
            log::warn!(
                "[XUDP SESSION READ] Dropping data without an admitted route for session {}",
                message.2
            );
            return Poll::Ready(Ok(None));
        };
        let target = match self.poll_routing_destination(cx, &message.1) {
            Poll::Ready(target) => target?,
            Poll::Pending => {
                self.incoming_message = Some(message);
                return Poll::Pending;
            }
        };
        let message = self.check_capacity(message, buf.remaining())?;
        buf.put_slice(&message.0);
        Self::log_delivery(&message, session_id);
        Poll::Ready(Ok(Some((session_id, target))))
    }

    fn log_delivery(message: &Incoming, session_id: MessageSessionId) {
        log::debug!(
            "[XUDP SESSION READ] Returning {} bytes for session {} to {}",
            message.0.len(),
            session_id,
            message.1
        );
    }
    fn check_capacity(&mut self, message: Incoming, remaining: usize) -> std::io::Result<Incoming> {
        if message.0.len() > remaining {
            self.incoming_message = Some(message);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "buffer too small for incoming message",
            ));
        }
        Ok(message)
    }
    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let original_filled = self.read_buffer.len();
        self.read_buffer.resize(original_filled + 8192, 0);
        let mut temp_buf = ReadBuf::new(&mut self.read_buffer[original_filled..]);

        log::debug!(
            "[XUDP SESSION READ] Reading from inner stream, current buffer has {} bytes",
            original_filled
        );
        let poll_result = Pin::new(&mut self.inner_stream).poll_read(cx, &mut temp_buf);

        let n = temp_buf.filled().len();
        self.read_buffer.truncate(original_filled + n);
        ready!(poll_result).inspect_err(|e| {
            log::error!("[XUDP SESSION READ] Error reading from inner stream: {}", e)
        })?;
        self.accept(n)
    }
    fn accept(&mut self, n: usize) -> Poll<std::io::Result<()>> {
        log::debug!(
            "[XUDP SESSION READ] Got {} bytes from inner stream (total buffer: {})",
            n,
            self.read_buffer.len()
        );

        if n == 0 {
            self.is_eof = true;
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF reached",
            )));
        }
        Poll::Ready(Ok(()))
    }
}
mod write;
impl AsyncSessionMessageStream for XudpMessageStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner_stream.peer_addr()
    }
}

#[cfg(test)]
mod tests;
