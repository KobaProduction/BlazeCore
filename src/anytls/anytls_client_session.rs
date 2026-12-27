//! AnyTLS Client Implementation
//!
//! Provides AnyTLS client support for outbound connections.
//! Creates multiplexed streams over a single TLS connection.

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::address::NetLocation;
use crate::anytls::anytls_padding::{PaddingFactory, SharedPadding, append_padding};
use crate::anytls::anytls_stream::{AnyTlsStream, STREAM_CHANNEL_BUFFER, StreamLifecycle};
use crate::anytls::anytls_types::{Command, FRAME_HEADER_SIZE, Frame, FrameCodec, StringMap};
use crate::async_stream::AsyncStream;
use crate::socks_handler::write_location_to_vec;

/// Outgoing message types for the unified writer channel
pub(super) enum OutgoingMessage {
    /// Buffered frames (Settings + SYN + destination) - sent as single TLS record
    /// This is used for the first stream to avoid fingerprinting
    Buffered {
        data: Bytes,
    },
    /// Control frame (Settings, SYN, etc.) - encoded in writer loop
    Control {
        cmd: Command,
        stream_id: u32,
        data: Bytes,
    },
    /// Data frame for a stream (PSH) - encoded in writer loop
    Data {
        stream_id: u32,
        data: Bytes,
    },
    /// FIN frame for a stream - encoded in writer loop
    Fin {
        stream_id: u32,
    },
    Flush {
        done: oneshot::Sender<()>,
    },
}

/// AnyTLS client session - manages multiplexed streams over a connection
///
/// Each session handles:
/// - Authentication with the server
/// - Protocol version negotiation
/// - Stream multiplexing (multiple logical streams over one connection)
/// - Frame-based communication
pub struct AnyTlsClientSession {
    state: Arc<ClientSessionState>,
    tasks: Vec<tokio::task::AbortHandle>,
}

struct WriteBatch {
    frame: BytesMut,
    padding: BytesMut,
    unflushed_bytes: usize,
}

impl WriteBatch {
    async fn flush<W: tokio::io::AsyncWrite + Unpin>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.flush().await?;
        self.unflushed_bytes = 0;
        Ok(())
    }

    async fn finish_data<W: tokio::io::AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        padding_active: bool,
        outgoing_rx: &mpsc::Receiver<OutgoingMessage>,
    ) -> io::Result<()> {
        const FLUSH_BATCH_BYTES: usize = 256 * 1024;
        self.unflushed_bytes += self.frame.len();
        let quota_reached = self.unflushed_bytes >= FLUSH_BATCH_BYTES;
        if padding_active || outgoing_rx.is_empty() || quota_reached {
            self.flush(writer).await?;
        }
        if quota_reached {
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

struct StreamEntry {
    sender: mpsc::Sender<Bytes>,
    lifecycle: Arc<StreamLifecycle>,
}

struct ClientSessionState {
    /// Stream management
    streams: Mutex<HashMap<u32, StreamEntry>>,
    stream_id_counter: AtomicU32,

    /// Unified channel for all outgoing messages (control frames and data)
    /// Using a single channel ensures proper ordering of SYN/data frames
    outgoing_tx: mpsc::Sender<OutgoingMessage>,

    /// Session state
    is_closed: Arc<AtomicBool>,

    /// Padding configuration
    padding: SharedPadding,

    /// Protocol version negotiation
    peer_version: AtomicU8,

    open_deadline: Mutex<Option<tokio::time::Instant>>,
    deadline_changed: Notify,

    /// Padding state (client only) - true until stop packets sent
    send_padding: AtomicBool,
    /// Packet counter for padding
    pkt_counter: AtomicU32,

    /// Initial buffer for coalescing Settings + first SYN + first destination
    /// This ensures they are sent as a single TLS record to avoid fingerprinting.
    /// Once taken (by first open_stream), this is None and subsequent streams
    /// are sent normally through the channel.
    initial_buffer: std::sync::Mutex<Option<BytesMut>>,

    /// Notify to break reader/writer loops when session is dropped
    close_notify: CancellationToken,
}

struct StreamRegistration {
    state: Arc<ClientSessionState>,
    armed: bool,
}

impl Drop for StreamRegistration {
    fn drop(&mut self) {
        if self.armed {
            // Settings or SYN may already be consumed/queued. Never recycle a
            // transport whose cancelled open has an ambiguous wire boundary.
            self.state.close();
        }
    }
}

impl std::fmt::Debug for AnyTlsClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsClientSession")
            .field("is_closed", &self.state.is_closed.load(Ordering::Relaxed))
            .field(
                "peer_version",
                &self.state.peer_version.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Drop for AnyTlsClientSession {
    fn drop(&mut self) {
        self.state.close();
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl AnyTlsClientSession {
    pub async fn new(
        transport: Box<dyn AsyncStream>,
        password: &str,
        padding: SharedPadding,
    ) -> io::Result<Arc<Self>> {
        let (state, tasks) = ClientSessionState::new(transport, password, padding).await?;
        Ok(Arc::new(Self { state, tasks }))
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
    ) -> io::Result<AnyTlsStream> {
        self.try_open_stream(destination)
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "Session is closed"))
    }

    /// Returns None only when closure is observed before this open queues any stream frames.
    pub(super) async fn try_open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
    ) -> io::Result<Option<AnyTlsStream>> {
        self.state
            .try_open_stream(destination, Arc::clone(self))
            .await
    }

    pub(super) fn remove_stream(&self, stream_id: u32) {
        self.state.streams.lock().remove(&stream_id);
    }

    pub(super) fn is_reusable(&self) -> bool {
        !self.state.is_closed.load(Ordering::Relaxed)
            && self.state.stream_id_counter.load(Ordering::Relaxed) < u32::MAX
    }

    pub(super) fn close(&self) {
        self.state.close();
    }
}

mod receive;
mod send;
impl ClientSessionState {
    fn close(&self) {
        self.is_closed.store(true, Ordering::Relaxed);
        self.close_notify.cancel();
        self.streams.lock().clear();
        *self.open_deadline.lock() = None;
    }

    /// Create a new client session on the given transport.
    ///
    /// This performs:
    /// 1. Send authentication frame (password_hash + padding)
    /// 2. Buffer client Settings frame (sent with first stream's SYN + destination)
    /// 3. Start reader/writer tasks
    ///
    /// The Settings frame is NOT sent immediately - it's buffered and will be
    /// sent together with the first stream's SYN and destination address as a
    /// single TLS record to avoid fingerprinting.
    ///
    /// Returns the session wrapped in Arc for shared ownership.
    pub async fn new(
        mut transport: Box<dyn AsyncStream>,
        password: &str,
        padding: SharedPadding,
    ) -> io::Result<(Arc<Self>, Vec<tokio::task::AbortHandle>)> {
        let password_hash = super::password_hash(password);
        let initial_padding = padding.read().clone();
        Self::send_auth(&mut transport, &password_hash, &initial_padding).await?;

        // Create unified channel for all outgoing messages
        let (outgoing_tx, outgoing_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);

        // Pre-encode Settings frame into initial buffer
        // This will be sent together with first SYN + destination as one TLS record
        let initial_buffer = Self::create_initial_buffer(&initial_padding);

        let session = Arc::new(Self::initial_state(outgoing_tx, padding, initial_buffer));
        // The first open queues Settings together with SYN and destination.
        let (read_half, write_half) = tokio::io::split(transport);
        let tasks = Self::spawn_tasks(Arc::clone(&session), read_half, write_half, outgoing_rx);

        Ok((session, tasks))
    }

    fn initial_state(
        outgoing_tx: mpsc::Sender<OutgoingMessage>,
        padding: SharedPadding,
        initial_buffer: BytesMut,
    ) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            stream_id_counter: AtomicU32::new(0),
            outgoing_tx,
            is_closed: Arc::new(AtomicBool::new(false)),
            padding,
            peer_version: AtomicU8::new(1), // Assume v1 until server confirms v2
            open_deadline: Mutex::new(None),
            deadline_changed: Notify::new(),
            send_padding: AtomicBool::new(true),
            pkt_counter: AtomicU32::new(0), // Start at 0, incremented before use
            initial_buffer: std::sync::Mutex::new(Some(initial_buffer)),
            close_notify: CancellationToken::new(),
        }
    }

    /// Create initial buffer with Settings frame pre-encoded
    fn create_initial_buffer(padding: &PaddingFactory) -> BytesMut {
        let mut settings = StringMap::new();
        settings.insert("v", "2");
        settings.insert("client", "blazecore-anytls/1.0");
        settings.insert("padding-md5", padding.md5());

        let settings_frame =
            Frame::with_data(Command::Settings, 0, Bytes::from(settings.to_bytes()));

        // Allocate buffer with room for Settings + SYN + typical destination
        let mut buffer = BytesMut::with_capacity(256);
        settings_frame
            .encode_into(&mut buffer)
            .expect("fixed settings fit a control frame");
        buffer
    }

    /// Send authentication frame
    async fn send_auth(
        transport: &mut Box<dyn AsyncStream>,
        password_hash: &[u8; 32],
        padding: &PaddingFactory,
    ) -> io::Result<()> {
        // Authentication has one u16 length, unlike framed padding which can span records.
        let padding_sizes = padding.generate_record_payload_sizes(0);
        let padding_len = padding_sizes
            .first()
            .copied()
            .unwrap_or(0)
            .clamp(0, u16::MAX as i32) as u16;

        // Build auth frame: SHA256(password) + padding_len(u16) + padding
        let mut auth_frame = Vec::with_capacity(34 + padding_len as usize);
        auth_frame.extend_from_slice(password_hash);
        auth_frame.extend_from_slice(&padding_len.to_be_bytes());
        if padding_len > 0 {
            auth_frame.resize(34 + padding_len as usize, 0);
        }

        transport.write_all(&auth_frame).await?;
        transport.flush().await?;

        Ok(())
    }

    /// Send a control frame through the writer channel (zero-copy)
    async fn send_control_frame(
        &self,
        cmd: Command,
        stream_id: u32,
        data: Bytes,
    ) -> io::Result<()> {
        self.outgoing_tx
            .send(OutgoingMessage::Control {
                cmd,
                stream_id,
                data,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session writer closed"))
    }

    /// Send buffered frames (Settings + SYN + destination) as single message
    async fn send_buffered(&self, data: Bytes) -> io::Result<()> {
        self.outgoing_tx
            .send(OutgoingMessage::Buffered { data })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session writer closed"))
    }

    fn spawn_tasks<R, W>(
        session: Arc<Self>,
        reader: R,
        writer: W,
        outgoing_rx: mpsc::Receiver<OutgoingMessage>,
    ) -> Vec<tokio::task::AbortHandle>
    where
        R: tokio::io::AsyncRead + Send + Unpin + 'static,
        W: tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let write = Self::writer_loop(
            Arc::downgrade(&session),
            writer,
            outgoing_rx,
            session.close_notify.clone(),
        );
        let writer_task = tokio::spawn(session.clone().run_io("writer", write));
        let watchdog_task = tokio::spawn(Self::watchdog_loop(Arc::clone(&session)));
        let read = Self::reader_loop(
            Arc::downgrade(&session),
            reader,
            session.close_notify.clone(),
        );
        let reader_task = tokio::spawn(session.run_io("reader", read));
        vec![
            writer_task.abort_handle(),
            reader_task.abort_handle(),
            watchdog_task.abort_handle(),
        ]
    }

    async fn run_io(
        self: Arc<Self>,
        name: &str,
        task: impl std::future::Future<Output = io::Result<()>>,
    ) {
        tokio::select! {
        result=task=>if let Err(error)=result{log::debug!("AnyTLS client {name} ended: {error}");},
        _=self.close_notify.cancelled()=>{}
        }
        self.close();
    }

    async fn watchdog_loop(session: Arc<Self>) {
        loop {
            let changed = session.deadline_changed.notified();
            let deadline = *session.open_deadline.lock();
            tokio::select! {
                                        _ = session.close_notify.cancelled() => return,
                                        _ = changed => {},
            _ = Self::wait_open_deadline(deadline) => {
                        if session.expired(){
                                                session.close();
                                                return;
                                            }
                                        }
                                    }
        }
    }

    async fn wait_open_deadline(deadline: Option<tokio::time::Instant>) {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }

    fn expired(&self) -> bool {
        let deadline = self.open_deadline.lock();
        let expired = deadline.is_some_and(|deadline| deadline <= tokio::time::Instant::now());
        if expired {
            self.is_closed.store(true, Ordering::Relaxed);
        }
        expired
    }
}
mod open;

pub(super) fn validate_destination(destination: &NetLocation) -> io::Result<()> {
    if destination
        .address()
        .hostname()
        .is_some_and(|host| host.len() > 255)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AnyTLS destination hostname exceeds 255 bytes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
