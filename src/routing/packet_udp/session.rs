//! Session-based forwarding for UDP packets received from an IP stack.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use blazecore_application::datagram_association::{admit_packet_destination, retain_packet};
use blazecore_application::datagram_setup::Disposition;
use blazecore_domain::datagram_association::{DatagramRead, PACKET};
use futures::{StreamExt, stream::FuturesUnordered};
use log::debug;
use lru::LruCache;
use tokio::io::ReadBuf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, Sleep, interval};
use tokio_util::time::{DelayQueue, delay_queue};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::address::NetLocation;
use crate::async_stream::AsyncMessageStream;
#[cfg(test)]
use crate::client_proxy_selector::ClientProxySelector;
#[cfg(test)]
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit, PacketResourceLimits};
use crate::routing::PacketRoute;
use crate::routing::ingress::{DatagramCapability, DatagramTarget};
use crate::routing::quic_startup::{self, HostnameReceiver, PendingQuic};

use crate::ip_stack::{
    packet::{PacketBuffer, PeerBinding},
    udp_packet::UdpMessage,
};

use super::channel::{UdpReader, UdpWriter};

type PacketSendError = mpsc::error::TrySendError<QueuedPacket>;

mod destinations;
mod driver;
mod forwarding;
use destinations::{Opening, Source, open_udp_destination};
use driver::session_task;
use forwarding::{Endpoints, destination_task};

/// Session timeout - sessions without activity are expired
#[cfg(test)]
const SESSION_TIMEOUT: Duration = PACKET.session_idle;

/// Holds an upload burst while the next task is waiting to be scheduled.
const CHANNEL_SIZE: usize = PACKET.upload_channel;

/// Bounds concurrent destination setup within a single source session.
const MAX_OPENING_DESTINATIONS: usize = 16;

/// Response channel buffer size. Bounds memory growth when destination
/// tasks produce responses faster than the manager can write to the stack.
const RESPONSE_CHANNEL_SIZE: usize = PACKET.response_channel;

/// Per-destination connection timeout (self-enforced by destination tasks)
const CONNECTION_TIMEOUT: Duration = PACKET.destination_idle;

/// Maximum time to wait for a single write to complete before treating
/// the connection as dead. Bounds orphan lifetime if the underlying
/// stream stalls (e.g. unresponsive remote, full TCP send buffer).
const WRITE_TIMEOUT: Duration = PACKET.write_timeout;

/// Maximum number of accepted datagrams an adapter can hold while awaiting a fourth.
const MAX_DEFERRED_WRITES: usize = 3;

/// Routes UDP packets from a TUN or WireGuard stack through the selected outbound.
///
/// Sessions are keyed by the local (app) address, ensuring each app's
/// traffic is handled independently and responses are routed correctly.
pub struct PacketUdpManager {
    reader: UdpReader,
    writer: UdpWriter,
    sessions: LruCache<SocketAddr, Session>,
    route: PacketRoute,
    /// Receives responses from destination tasks (across all sessions)
    response_rx: mpsc::Receiver<DestinationResponse>,
    destination_tasks: DestinationTasks,
    destination_limits: DestinationLimits,
    queued_bytes: Arc<Budget>,
    compact_payloads: bool,
}

#[derive(Clone)]
struct DestinationTasks {
    responses: mpsc::Sender<DestinationResponse>,
    tracker: TaskTracker,
}

struct DestinationResponse {
    message: UdpMessage,
    cancellation: Option<CancellationToken>,
}

async fn wait_response_cancel(cancellation: Option<&CancellationToken>) {
    match cancellation {
        Some(cancellation) => cancellation.cancelled().await,
        None => std::future::pending().await,
    }
}

struct QueuedPacket {
    payload: PacketBuffer,
    _permit: BudgetPermit,
}

impl QueuedPacket {
    fn reserve(payload: PacketBuffer, budget: &Arc<Budget>, compact: bool) -> Option<Self> {
        let (permit, payload) = retain_packet(
            payload.len(),
            |bytes| budget.acquire(bytes),
            || payload.into_payload(compact),
        )?;
        Some(Self {
            payload,
            _permit: permit,
        })
    }
}

/// Holds a source queue slot until the packet reaches a destination task or is dropped.
struct SessionPacket {
    packet: QueuedPacket,
    _slot: OwnedSemaphorePermit,
}

/// A UDP session for a single local (app) address.
struct Session {
    peer: PeerBinding,
    /// Channel to send outgoing packets to the session task
    tx: mpsc::Sender<(SocketAddr, SessionPacket)>,
    /// Shared by the ingress channel and packets retained while opening destinations.
    backlog: Arc<Semaphore>,
    /// Handle to the session task
    handle: tokio::task::JoinHandle<()>,
    /// Last activity time
    last_active: Instant,
}

impl Session {
    fn is_alive(&self) -> bool {
        !self.handle.is_finished()
    }

    fn try_send(&self, address: SocketAddr, packet: QueuedPacket) -> Result<(), PacketSendError> {
        use mpsc::error::TrySendError;

        let Ok(slot) = self.backlog.clone().try_acquire_owned() else {
            return Err(TrySendError::Full(packet));
        };
        let packet = SessionPacket {
            packet,
            _slot: slot,
        };
        self.tx
            .try_send((address, packet))
            .map_err(|error| match error {
                TrySendError::Full((_, packet)) => TrySendError::Full(packet.packet),
                TrySendError::Closed((_, packet)) => TrySendError::Closed(packet.packet),
            })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn session_cache(maximum: Option<usize>) -> LruCache<SocketAddr, Session> {
    let mut sessions = LruCache::unbounded();
    if let Some(limit) = maximum {
        sessions.resize(NonZeroUsize::new(limit).unwrap());
    }
    sessions
}

fn write_result(result: io::Result<()>) -> io::Result<()> {
    if let Err(error) = result {
        if error.kind() == io::ErrorKind::BrokenPipe {
            return Err(error);
        }
        debug!("[TunUdpManager] Failed to write response to TUN: {}", error);
    }
    Ok(())
}

impl PacketUdpManager {
    #[cfg(any(test, feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn destination_counter(&self) -> Arc<Budget> {
        self.destination_limits.total.clone()
    }

    /// Create a new TUN UDP manager.
    pub(crate) fn new(
        reader: UdpReader,
        writer: UdpWriter,
        route: PacketRoute,
        limits: PacketResourceLimits,
        tasks: TaskTracker,
    ) -> Self {
        let (response_tx, response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
        Self {
            reader,
            writer,
            sessions: session_cache(limits.max_udp_sessions),
            route,
            response_rx,
            destination_tasks: DestinationTasks {
                responses: response_tx,
                tracker: tasks,
            },
            destination_limits: DestinationLimits {
                total: Arc::new(Budget::new(limits.max_udp_destinations)),
                per_session: limits.max_udp_destinations_per_session,
            },
            queued_bytes: Arc::new(Budget::new(limits.max_udp_queued_bytes)),
            compact_payloads: limits.max_udp_queued_bytes.is_some(),
        }
    }

    /// Run the UDP manager until shutdown.
    pub async fn run(mut self) -> io::Result<()> {
        debug!("[TunUdpManager] Starting");
        let mut cleanup_interval = interval(PACKET.reclaim_interval);
        loop {
            tokio::select! {
                Some(response) = self.response_rx.recv() => self.write_response(response).await?,
                packet = self.reader.next() => {
                    let Some(packet) = packet else { break };
                    self.receive(packet);
                }
                _ = cleanup_interval.tick() => self.cleanup_sessions(),
            }
        }
        debug!("[TunUdpManager] TUN reader closed, stopping");
        Ok(())
    }

    fn receive(&mut self, (payload, local_addr, remote_addr): UdpMessage) {
        debug!(
            "[TunUdpManager] Packet: {} -> {} ({} bytes)",
            local_addr,
            remote_addr,
            payload.len()
        );

        if !payload.peer.retired() {
            self.handle_packet(local_addr, remote_addr, payload);
        }
    }
    fn current_response(&self, message: &UdpMessage) -> bool {
        let binding = &message.0.peer;
        match self.sessions.peek(&message.2) {
            Some(session) => !binding.retired() && session.peer.same_peer(binding),
            None => binding.0.is_none(),
        }
    }

    async fn write_response(
        &mut self,
        DestinationResponse {
            message,
            cancellation,
        }: DestinationResponse,
    ) -> io::Result<()> {
        if !self.current_response(&message) {
            return Ok(());
        }
        let dst_addr = message.2;
        let binding = message.0.peer.clone();
        let received_at = Instant::now();
        let result = tokio::select! {
            biased;
            () = wait_response_cancel(cancellation.as_ref()) => return Ok(()),
            () = wait_response_cancel(binding.0.as_ref().map(|p| &p.retired)) => return Ok(()),
            _result = self.writer.send(message) => _result,
        };
        if result.is_ok() && !binding.retired() {
            self.note_response(dst_addr, received_at);
        }
        write_result(result)
    }

    fn note_response(&mut self, address: SocketAddr, received_at: Instant) {
        if let Some(session) = self.sessions.get_mut(&address) {
            session.last_active = received_at;
        }
    }

    /// Handle an incoming UDP packet from the TUN.
    ///
    /// Uses try_send to avoid blocking the manager event loop on a single
    /// overloaded session (prevents head-of-line blocking at the manager level).
    fn handle_packet(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        mut payload: PacketBuffer,
    ) {
        let peer = std::mem::take(&mut payload.peer);
        let Some(packet) =
            QueuedPacket::reserve(payload, &self.queued_bytes, self.compact_payloads)
        else {
            debug!("[TunUdpManager] UDP queued byte budget exhausted, dropping packet");
            return;
        };
        self.ensure_session(local_addr, &peer);
        let session = self.sessions.get_mut(&local_addr).unwrap();
        match session.try_send(remote_addr, packet) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!("[TunUdpManager] Session queue full for {local_addr}, dropping packet")
            }
            Err(mpsc::error::TrySendError::Closed(packet)) => {
                self.retry(local_addr, remote_addr, packet, peer)
            }
        }
    }

    fn ensure_session(&mut self, local_addr: SocketAddr, peer: &PeerBinding) {
        if let Some(session) = self.sessions.get_mut(&local_addr)
            && session.is_alive()
            && session.peer.same_peer(peer)
        {
            session.last_active = Instant::now();
            return;
        }
        // Reassignment of the same IP and port invalidates pending destinations too.
        self.sessions.pop(&local_addr);
        self.create_session(local_addr, peer.clone());
    }

    fn retry(
        &mut self,
        local_addr: SocketAddr,
        address: SocketAddr,
        packet: QueuedPacket,
        peer: PeerBinding,
    ) {
        debug!(
            "[TunUdpManager] Session for {} closed, recreating",
            local_addr
        );
        self.sessions.pop(&local_addr);
        self.create_session(local_addr, peer);
        // Retry once on the fresh session
        if let Some(session) = self.sessions.get_mut(&local_addr) {
            let _ = session.try_send(address, packet);
        }
    }

    /// Create a new session for a local address.
    fn create_session(&mut self, peer_addr: SocketAddr, peer: PeerBinding) {
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
        let task = session_task(
            peer_addr,
            rx,
            self.destination_tasks.clone(),
            self.route.clone(),
            self.destination_limits.clone(),
        );
        let task = crate::wireguard::with_peer(peer.clone(), Box::pin(task));
        let handle = self.destination_tasks.tracker.spawn(task);
        let session = Session {
            peer,
            tx,
            backlog: Arc::new(Semaphore::new(CHANNEL_SIZE)),
            handle,
            last_active: Instant::now(),
        };

        self.sessions.push(peer_addr, session);
    }

    /// Clean up expired and dead sessions.
    fn cleanup_sessions(&mut self) {
        let now = Instant::now();
        let expired: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                PACKET.session_expired(session.is_alive(), || {
                    now.duration_since(session.last_active)
                })
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in expired {
            debug!("[TunUdpManager] Removing expired session for {}", addr);
            self.sessions.pop(&addr);
        }
    }
}

/// Per-destination state tracked by the session task.
///
/// Aborts the destination task on drop, ensuring child tasks are cleaned
/// up in all exit paths: graceful shutdown, LRU eviction, abort cancellation.
struct ForwardingDestination {
    /// Sends write requests to the destination task
    write_tx: mpsc::Sender<QueuedPacket>,
    /// Aborted on drop to terminate the destination task immediately
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for ForwardingDestination {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

enum OpenedDestination {
    Forwarding(ForwardingDestination),
    Rejected(BudgetPermit),
}

enum DestinationEntry {
    Forwarding(ForwardingDestination),
    Rejected {
        expiry: delay_queue::Key,
        _permit: BudgetPermit,
    },
}

#[derive(Clone)]
struct DestinationLimits {
    total: Arc<Budget>,
    per_session: Option<usize>,
}

struct PendingDestination {
    packets: VecDeque<SessionPacket>,
    quic: Option<PendingQuic>,
}

#[derive(Default)]
struct Destinations {
    active: HashMap<NetLocation, DestinationEntry>,
    /// Allocated only for source sessions with a rejected destination.
    rejected_expiry: Option<Box<DelayQueue<NetLocation>>>,
    /// Packets retained during QUIC inspection, admission, and connection setup.
    pending: HashMap<NetLocation, PendingDestination>,
    /// Prepared destinations in the order they became ready for connection setup.
    waiting: VecDeque<(NetLocation, DatagramTarget)>,
}

#[cfg(test)]
mod lifecycle_tests;
