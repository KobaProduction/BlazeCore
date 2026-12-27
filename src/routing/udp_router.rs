//! UDP Router - Per-destination routing for multi-destination UDP streams.
//!
//! This implementation uses:
//! - IndexMap with FxHasher for fast session storage with stable iteration order
//! - Separate buffer pools for outbound/inbound to prevent starvation
//! - Zero-copy queuing: read directly into pool buffer, queue if write pending
//! - DelayQueue for O(1) session expiry (no iteration)
//! - Work queues for pending writes/flushes/responses (no iteration over all sessions)

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use blazecore_application::datagram_association::{
    self, PendingRoute, SetupCompletion, SetupFailure, SetupResolution, StartAdmission,
    StartupBudget, StartupPressure, StartupReservation,
};
#[cfg(test)]
use blazecore_domain::datagram_association::BlockCache;
use blazecore_domain::datagram_association::{
    DatagramRead, Directions, DrainWork, OutgoingWrite, ROUTER, Retirement, RouteEntry, SessionEnd,
};
use indexmap::IndexMap;
use log::{debug, warn};
use lru::LruCache;
use rustc_hash::{FxBuildHasher, FxHashMap};
use tokio::io::ReadBuf;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::time::{DelayQueue, delay_queue};

use super::ingress::DatagramCapability;
use super::quic_startup;
use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadSessionMessage,
    AsyncReadTargetedMessage, AsyncSessionMessageStream, AsyncShutdownMessage,
    AsyncShutdownMessageExt, AsyncTargetedMessageStream, AsyncWriteMessage,
    AsyncWriteSessionMessage, AsyncWriteSourcedMessage, MessageSessionId,
    is_terminal_datagram_write,
};
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit, ResourceScope};
use crate::util::allocate_vec;

/// Timeout for inactive sessions
const SESSION_TIMEOUT_SECS: u64 = ROUTER.idle_timeout.as_secs();

/// Maximum UDP packet size
const MAX_UDP_PACKET_SIZE: usize = ROUTER.packet_bytes;

/// Maximum number of blocked destinations to remember (LRU eviction)
const MAX_BLOCKED_ENTRIES: usize = ROUTER.blocked_entries;

/// Buffer pool size for outbound (server → remote) - one per concurrent session
const REMOTE_WRITE_POOL_SIZE: usize = ROUTER.remote_write_pool;

/// Buffer pool size for inbound (remote → server) - all go to same writer
const SERVER_WRITE_POOL_SIZE: usize = ROUTER.server_write_pool;

/// Max pending server writes per session (prevents one chatty session from starving others)
const MAX_PENDING_SERVER_WRITES_PER_SESSION: usize = ROUTER.server_writes_per_session;

/// Max concurrent session creation attempts (limits resource usage under burst)
#[cfg(test)]
const MAX_PENDING_CREATES: usize = ROUTER.pending_creates;
const MAX_STARTUP_PACKETS: usize = ROUTER.startup_slots();
const MAX_STARTUP_BYTES: usize = ROUTER.startup_bytes();
#[cfg(test)]
const MAX_PENDING_SHUTDOWNS: usize = ROUTER.pending_shutdowns;
const SESSION_SETUP_TIMEOUT: Duration = ROUTER.setup_timeout;
const SHUTDOWN_TIMEOUT: Duration = ROUTER.shutdown_timeout;
const EOF_DRAIN_TIMEOUT: Duration = ROUTER.drain_timeout;

/// How often to check if pings are needed
const PING_CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// Ping streams that haven't had writes for this long
const PING_IDLE_THRESHOLD: Duration = Duration::from_secs(30);

/// Session identifier - incrementing counter, never reused
type SessionKey = usize;
mod inbound;
mod lifecycle;
mod outbound;
mod server;
mod startup;
mod state;
pub use server::ServerStream;
use state::{Lifecycle, Policy, RemoteWrites, Responses, Startup};

/// Lazy buffer pool for backpressure management.
///
/// Buffers are created on-demand up to max_count, then reused.
/// Acquired buffers are either released immediately (if write succeeds)
/// or moved into a queue (zero-copy).
struct BufferPool {
    buffers: Vec<Box<[u8]>>,
    max_count: usize,
    created_count: usize,
}

impl BufferPool {
    fn new(max_count: usize) -> Self {
        Self {
            buffers: Vec::with_capacity(max_count),
            max_count,
            created_count: 0,
        }
    }

    #[inline]
    fn acquire(&mut self) -> Option<Box<[u8]>> {
        // Try to reuse existing buffer
        if let Some(buf) = self.buffers.pop() {
            return Some(buf);
        }

        // Create new if under limit
        if self.created_count < self.max_count {
            self.created_count += 1;
            Some(allocate_vec(MAX_UDP_PACKET_SIZE).into_boxed_slice())
        } else {
            None
        }
    }

    #[inline]
    fn release(&mut self, buf: Box<[u8]>) {
        self.buffers.push(buf);
    }

    #[inline]
    fn deallocate(&mut self) {
        let buffers = std::mem::take(&mut self.buffers);
        self.created_count -= buffers.len();
    }
}

type KeyState = RouteEntry<SessionKey>;

/// How to look up the session for a packet
#[derive(Clone)]
enum LookupKey {
    /// For Targeted streams: use destination
    Destination(NetLocation),
    /// For SessionBased streams: use protocol session_id
    SessionId(MessageSessionId),
}

/// Session lookup strategy - determined by server stream type
enum SessionLookup {
    /// For Targeted: destination -> KeyState
    ByDestination(FxHashMap<NetLocation, KeyState>),
    /// For SessionBased: session_id -> KeyState
    BySessionId(FxHashMap<MessageSessionId, KeyState>),
}

/// A routing session (one per unique flow)
struct RoutingSession {
    cancelled: Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
    permit: Option<crate::resources::BudgetPermit>,
    /// The destination this session routes to
    destination: NetLocation,

    /// The session's session id if this is a session UDP stream
    session_id: MessageSessionId,

    /// Original protocol destination, independent of restoration and overrides.
    reply_identity: NetLocation,

    /// The lookup key for this session (needed for removal from lookup map)
    lookup_key: LookupKey,

    /// The remote connection
    remote: Box<dyn AsyncMessageStream>,

    /// Count of pending writes in remote_write_queue for this session
    in_remote_write_queue: usize,

    /// Is there a pending flush?
    in_remote_flush_queue: bool,

    /// Count of pending responses in server_write_queue for this session
    in_server_write_queue: usize,

    /// Key for DelayQueue (to cancel/reset expiry timer)
    expiry_key: Option<delay_queue::Key>,

    remote_directions: Directions,

    /// Last time we wrote to the remote (for ping decisions)
    last_write: Instant,

    /// Last iteration when expiry was reset (to avoid redundant resets)
    last_expiry_iteration: usize,
}

impl RoutingSession {
    fn new(
        destination: NetLocation,
        session_id: MessageSessionId,
        reply_identity: NetLocation,
        lookup_key: LookupKey,
        remote: Box<dyn AsyncMessageStream>,
    ) -> Self {
        let cancelled = remote
            .flow()
            .map(|flow| Box::pin(flow.cancel.clone().cancelled_owned()));
        Self {
            cancelled,
            permit: None,
            destination,
            session_id,
            reply_identity,
            lookup_key,
            remote,
            in_remote_write_queue: 0,
            in_remote_flush_queue: false,
            in_server_write_queue: 0,
            expiry_key: None, // Set after insert when we have the SessionId
            remote_directions: Directions::default(),
            last_write: Instant::now(),
            last_expiry_iteration: 0,
        }
    }

    /// Check if session should be removed.
    #[inline]
    fn should_remove(&self) -> bool {
        self.remote_directions.both_closed()
    }

    fn mark_read_eof(&mut self, id: SessionKey, removals: &mut HashSet<SessionKey>) {
        self.remote_directions.close_read();
        if self.should_remove() {
            removals.insert(id);
        }
    }

    /// Reset session expiry timer (skips if already reset this iteration)
    #[inline]
    fn reset_expiry(
        &mut self,
        expiry_queue: &mut DelayQueue<SessionKey>,
        _id: SessionKey,
        iteration: usize,
    ) {
        if self.last_expiry_iteration == iteration {
            return; // Already reset this iteration
        }
        self.last_expiry_iteration = iteration;

        // Use reset() which is more efficient than remove() + insert()
        // as it reuses the same slab entry and key
        if let Some(ref key) = self.expiry_key {
            expiry_queue.reset(key, Duration::from_secs(SESSION_TIMEOUT_SECS));
        }
    }
}

/// A pending write waiting to be sent to remote
struct PendingWrite {
    id: SessionKey,
    buf: PendingWriteBuffer,
    len: usize,
}

struct StartupPacket {
    data: Box<[u8]>,
    _bytes: crate::resources::BudgetPermit,
    _slot: crate::resources::BudgetPermit,
}

struct RouterStartupBudget<'a> {
    resources: &'a ResourceScope,
    slots: &'a Arc<Budget>,
    bytes: &'a Arc<Budget>,
}

impl StartupBudget for RouterStartupBudget<'_> {
    type Permit = BudgetPermit;

    fn reserve_stream(&mut self) -> Option<BudgetPermit> {
        self.resources.try_stream()
    }

    fn reserve_slot(&mut self) -> Option<BudgetPermit> {
        self.slots.acquire(1)
    }

    fn reserve_bytes(&mut self, bytes: usize) -> Option<BudgetPermit> {
        self.bytes.acquire(bytes)
    }
}

enum PendingWriteBuffer {
    Pooled(Box<[u8]>),
    Startup(StartupPacket),
}

impl PendingWriteBuffer {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled(buf) => buf,
            Self::Startup(packet) => &packet.data,
        }
    }

    fn release(self, pool: &mut BufferPool) {
        // Compact startup storage must never enter the fixed-size receive pool.
        if let Self::Pooled(buf) = self {
            pool.release(buf);
        }
    }
}

struct PendingResponse {
    id: SessionKey,
    buf: Box<[u8]>,
    len: usize,
    source: NetLocation,
    session_id: MessageSessionId,
    cancellation: Option<CancellationToken>,
}

/// Packet info extracted from server stream
struct InboundPacket {
    destination: NetLocation,
    session_id: MessageSessionId,
}

/// Result of session creation
struct SessionCreateResult {
    permit: crate::resources::BudgetPermit,
    remote: Box<dyn AsyncMessageStream>,
    reply_identity: NetLocation,
}

/// Type alias for the session creation future
type SessionCreateFuture = Pin<Box<dyn Future<Output = io::Result<SessionCreateResult>> + Send>>;

/// Pending session creation state
struct PendingSessionCreate {
    route: PendingRoute,
    lookup_key: LookupKey,
    destination: NetLocation,
    session_id: MessageSessionId,
    packets: Vec<StartupPacket>,
    quic: Option<quic_startup::PendingQuic>,
    future: SessionCreateFuture,
}

struct PendingShutdown {
    cancelled: Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
    _permit: Option<crate::resources::BudgetPermit>,
    stream: Box<dyn AsyncMessageStream>,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

/// The unified UDP router
pub struct UdpRouter<'a> {
    server: &'a mut ServerStream,
    /// Lookup: maps flow key -> session state
    session_lookup: SessionLookup,

    sessions: IndexMap<SessionKey, RoutingSession, FxBuildHasher>,
    next_session_id: SessionKey,
    /// Round-robin position for fair session polling
    session_poll_position: usize,
    /// Blocked destinations (LRU-bounded)
    blocked: LruCache<NetLocation, ()>,

    startup: Startup,
    outgoing: RemoteWrites,
    responses: Responses,
    lifecycle: Lifecycle,
    server_directions: Directions,
    policy: Policy,
    resources: Arc<crate::resources::ResourceScope>,
}

impl<'a> UdpRouter<'a> {
    /// Create a new UDP router.
    pub fn new(
        server: &'a mut ServerStream,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let session_lookup = SessionLookup::new(server);
        Self {
            server,
            session_lookup,
            sessions: IndexMap::with_hasher(FxBuildHasher),
            next_session_id: 0,
            session_poll_position: 0,
            blocked: LruCache::new(NonZeroUsize::new(MAX_BLOCKED_ENTRIES).unwrap()),
            startup: Startup::new(),
            outgoing: RemoteWrites::new(),
            responses: Responses::new(need_initial_flush),
            lifecycle: Lifecycle::new(),
            server_directions: Directions::default(),
            policy: Policy::new(selector, resolver),
            resources: Arc::clone(resources),
        }
    }
}

impl<'a> Future for UdpRouter<'a> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        this.cancel_flows(cx);
        this.lifecycle.iteration = this.lifecycle.iteration.wrapping_add(1);

        let ping_triggered = this.lifecycle.ping_timer.poll_tick(cx).is_ready();

        // Each direction runs independently to exhaustion.
        this.poll_outbound(cx, ping_triggered);
        this.poll_inbound(cx, ping_triggered);
        this.reap(cx);
        this.poll_drain(cx)
    }
}

fn proceed(cx: &mut Context<'_>) -> bool {
    match tokio::task::coop::poll_proceed(cx) {
        Poll::Ready(coop) => {
            coop.made_progress();
            true
        }
        Poll::Pending => false,
    }
}

/// Run per-destination routing for any server UDP stream type.
pub async fn run_udp_routing(
    mut server: ServerStream,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    need_initial_flush: bool,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    let result = UdpRouter::new(
        &mut server,
        selector,
        resolver,
        need_initial_flush,
        resources,
    )
    .await;
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, server.shutdown_message()).await;
    result
}

#[cfg(test)]
mod tests;
