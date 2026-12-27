//! AnyTLS Session implementation
//!
//! A Session manages multiple Streams over a single TLS connection,
//! handling framing, multiplexing, padding, and stream routing.

mod ingress;
use crate::address::{Address, NetLocation};
use crate::anytls::anytls_padding::{CHECK_MARK, PaddingFactory, append_padding};
use crate::anytls::anytls_stream::{AnyTlsStream, STREAM_CHANNEL_BUFFER};
use crate::anytls::anytls_types::{Command, FRAME_HEADER_SIZE, Frame, FrameCodec, StringMap};
use crate::async_stream::AsyncTargetedMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional;
use crate::copy_bidirectional_message::copy_bidirectional_message;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::routing::ingress::fixed;
use crate::routing::{ServerStream, run_udp_routing};
use crate::socks_handler::read_location_direct;
use crate::tcp::ingress::IngressCapability;
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS, UotV1ServerStream};
use bytes::{Bytes, BytesMut};
use parking_lot::{Mutex as SyncMutex, RwLock};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Timeout for control frame writes (matches reference implementation)
const CONTROL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

const STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

async fn cancelled_fin(stream: &mut AnyTlsStream) {
    let _ = tokio::time::timeout(Duration::from_millis(250), stream.shutdown()).await;
}

async fn setup_timeout<T>(
    future: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(STREAM_SETUP_TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AnyTLS stream setup timed out"))?
}

async fn shutdown_uot_relay<S, C>(
    server_stream: &mut S,
    client_stream: &mut C,
    flow: Option<&crate::control::flows::FlowEntry>,
) -> bool
where
    S: crate::async_stream::AsyncMessageStream + ?Sized,
    C: crate::async_stream::AsyncMessageStream + ?Sized,
{
    tokio::select! {
        biased;
        _ = crate::control::tracked_stream::wait_cancel(flow) => true,
        _ = async {
            futures::join!(
                crate::util::shutdown_message_stream(server_stream),
                crate::util::shutdown_message_stream(client_stream),
            );
        } => false,
    }
}

struct UotSetupFailure {
    blocked: bool,
    error: io::Error,
}
impl UotSetupFailure {
    fn response(self) -> (io::Error, String) {
        if self.blocked {
            (
                io::Error::new(io::ErrorKind::ConnectionRefused, "UDP blocked by rules"),
                "UDP blocked by rules".into(),
            )
        } else {
            let message = format!("UDP connect failed: {}", self.error);
            (self.error, message)
        }
    }
}

type FixedUotSetup<'stream, 'session> =
    fixed::DeferredVless<&'stream mut AnyTlsStream, AnyTlsDatagramAck<'session>>;

struct AnyTlsDatagramAck<'a>(&'a AnyTlsSession);

impl fixed::Acknowledge<&mut AnyTlsStream> for AnyTlsDatagramAck<'_> {
    async fn acknowledge(&mut self, stream: &mut &mut AnyTlsStream) -> io::Result<()> {
        self.0.send_synack(stream.id(), None).await
    }
}

struct SessionRunGuard<'a>(&'a AnyTlsSession);

impl Drop for SessionRunGuard<'_> {
    fn drop(&mut self) {
        self.0.close_state();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ServerRoutes {
    pub(super) resolver: Arc<dyn Resolver>,
    proxy_provider: Arc<ClientProxySelector>,
    udp_enabled: bool,
}
impl ServerRoutes {
    pub(crate) fn new(
        resolver: Arc<dyn Resolver>,
        proxy_provider: Arc<ClientProxySelector>,
        udp_enabled: bool,
    ) -> Self {
        Self {
            resolver,
            proxy_provider,
            udp_enabled,
        }
    }
}
pub(super) struct ServerSessionOptions {
    pub routes: ServerRoutes,
    pub user_name: String,
}
struct FrameBuffer {
    /// Padding state (client only)
    send_padding: AtomicBool,
    pkt_counter: AtomicU32,

    /// Buffering state (for initial settings+SYN coalescing)
    buffering: AtomicBool,
    buffer: Mutex<Vec<u8>>,

    /// Reusable write buffer to avoid allocations in hot path
    write_buf: Mutex<BytesMut>,
}
impl Default for FrameBuffer {
    fn default() -> Self {
        Self {
            send_padding: AtomicBool::new(false), // Server doesn't pad by default
            pkt_counter: AtomicU32::new(0),
            buffering: AtomicBool::new(false),
            buffer: Mutex::new(Vec::new()),
            // Pre-allocate write buffer for max frame size (64KB + header + some margin)
            write_buf: Mutex::new(BytesMut::with_capacity(65536 + FRAME_HEADER_SIZE + 64)),
        }
    }
}

struct Transport {
    /// Underlying connection (split into reader/writer)
    reader: Mutex<Box<dyn AsyncRead + Send + Unpin>>,
    writer: Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    /// Channel for receiving outgoing data from streams (bounded for backpressure)
    outgoing_rx: Mutex<mpsc::Receiver<(u32, Bytes)>>,
    outgoing_tx: mpsc::Sender<(u32, Bytes)>,
}
/// AnyTLS Session manages multiplexed streams over a connection
pub struct AnyTlsSession {
    resources: Arc<ResourceScope>,
    io: Transport,

    /// Stream management (bounded channels for backpressure)
    streams: RwLock<HashMap<u32, mpsc::Sender<Bytes>>>,

    /// Active stream handler tasks (for cancellation on session close)
    stream_tasks: SyncMutex<HashMap<u32, JoinHandle<()>>>,

    /// Session state
    is_closed: Arc<AtomicBool>,
    cancel: CancellationToken,

    /// Padding configuration
    padding: Arc<PaddingFactory>,

    /// Client/Server mode
    is_client: bool,

    output: FrameBuffer,

    /// Protocol version negotiation
    peer_version: AtomicU8,

    /// Server settings received
    received_client_settings: AtomicBool,

    // === Stream handling dependencies (server mode) ===
    /// Resolver for destination addresses (always required)
    resolver: Arc<dyn Resolver>,

    /// Proxy provider for routing decisions (always required - direct connect is dangerous)
    proxy_provider: Arc<ClientProxySelector>,
    tcp_ingress: IngressCapability,

    /// UDP enabled for UoT support
    udp_enabled: bool,

    /// Authenticated user name for logging
    user_name: String,
    peer: Option<std::net::SocketAddr>,

    /// Initial data buffered during auth (to be prepended to first read)
    /// Uses std::sync::Mutex since it's only accessed once with no await points
    initial_data: std::sync::Mutex<Option<Box<[u8]>>>,
}

impl AnyTlsSession {
    /// Create a new server session with optional initial data that was buffered during auth.
    ///
    /// If `initial_data` is provided, it will be prepended to the first read in recv_loop.
    pub fn new_server_with_initial_data<IO>(
        conn: IO,
        padding: Arc<PaddingFactory>,

        options: ServerSessionOptions,
        initial_data: Option<Box<[u8]>>,
        resources: &Arc<ResourceScope>,
    ) -> Arc<Self>
    where
        IO: crate::async_stream::AsyncStream + 'static,
    {
        let peer = conn.peer_addr();
        let mut session = Self::create(conn, padding, options, resources);
        session.peer = peer;
        session.initial_data = std::sync::Mutex::new(initial_data);
        Arc::new(session)
    }
    fn create<IO: crate::async_stream::AsyncStream + 'static>(
        conn: IO,
        padding: Arc<PaddingFactory>,
        options: ServerSessionOptions,
        resources: &Arc<ResourceScope>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(conn);
        let (outgoing_tx, outgoing_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER * 4);
        let io = Transport {
            reader: Mutex::new(Box::new(reader)),
            writer: Mutex::new(Box::new(writer)),
            outgoing_rx: Mutex::new(outgoing_rx),
            outgoing_tx,
        };
        Self::from_transport(io, padding, options, resources)
    }
    fn from_transport(
        io: Transport,
        padding: Arc<PaddingFactory>,
        options: ServerSessionOptions,
        resources: &Arc<ResourceScope>,
    ) -> Self {
        Self {
            io,
            resources: resources.clone(),
            streams: RwLock::default(),
            stream_tasks: SyncMutex::default(),
            is_closed: Arc::default(),
            cancel: CancellationToken::new(),
            padding,
            is_client: false,
            output: FrameBuffer::default(),
            peer_version: AtomicU8::default(),
            received_client_settings: AtomicBool::default(),
            resolver: options.routes.resolver,
            tcp_ingress: options.routes.proxy_provider.clone().into(),
            proxy_provider: options.routes.proxy_provider,
            udp_enabled: options.routes.udp_enabled,
            user_name: options.user_name,
            peer: None,
            initial_data: std::sync::Mutex::default(),
        }
    }

    /// Create a minimal server session for testing protocol framing.
    ///
    /// Uses stub resolver/proxy_provider that panic if stream forwarding is attempted.
    /// Use this only for testing protocol framing, not end-to-end stream handling.
    #[cfg(test)]
    pub fn new_server_test<IO>(
        conn: IO,
        padding: Arc<PaddingFactory>,
        resources: &Arc<ResourceScope>,
    ) -> Arc<Self>
    where
        IO: crate::async_stream::AsyncStream + 'static,
    {
        use crate::client_proxy_selector::ConnectRule;
        use crate::resolver::NativeResolver;

        // Create a "block all" proxy selector - tests that need real routing should
        // use the full constructor with proper dependencies
        let proxy_provider = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
            vec![],
            crate::client_proxy_selector::ConnectAction::Block,
        )]));

        let options = ServerSessionOptions {
            routes: ServerRoutes::new(Arc::new(NativeResolver), proxy_provider, false),
            user_name: String::new(),
        };
        Arc::new(Self::create(conn, padding, options, resources))
    }

    /// Check if the session is closed
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Relaxed)
    }

    fn close_state(&self) {
        if self
            .is_closed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            // Abort all active stream handler tasks first
            // This prevents memory leaks from hung tasks holding Arc<Self>
            {
                let mut tasks = self.stream_tasks.lock();
                for (stream_id, handle) in tasks.drain() {
                    log::trace!("Aborting stream task {}", stream_id);
                    handle.abort();
                }
            }

            // Clear all streams (drops senders, signals EOF to any remaining receivers)
            self.streams.write().clear();
            self.cancel.cancel();
        }
    }

    /// Close the session and allow a bounded transport shutdown.
    pub async fn close(&self) {
        self.close_state();
        if let Ok(mut writer) = self.io.writer.try_lock() {
            let _ = tokio::time::timeout(CONTROL_FRAME_TIMEOUT, writer.shutdown()).await;
        }
    }

    /// Get the peer protocol version
    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Relaxed)
    }

    /// Run the session (blocking)
    ///
    /// This starts the receive loop and processes frames until the connection closes.
    /// New streams are handled internally using the configured resolver and proxy_provider.
    pub async fn run(self: &Arc<Self>) -> io::Result<()> {
        let _guard = SessionRunGuard(self);
        let result = tokio::select! {
            _result = self.recv_loop() => _result,
            _ = self.process_outgoing() => Ok(()),
            _ = self.cancel.cancelled() => Ok(()),
        };
        self.close().await;
        result
    }
}
mod forward;
mod receive;
mod send;

#[cfg(test)]
mod tests;
