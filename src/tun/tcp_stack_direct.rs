//! Direct TCP Stack Manager for smoltcp integration.
//!
//! This module manages the smoltcp TCP/IP stack in a dedicated OS thread,
//! waiting for packet readiness, timers, and cross-thread notifications.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    panic::{self, AssertUnwindSafe},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use log::{debug, info, trace, warn};
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    socket::tcp::{Socket as TcpSocket, State as TcpState},
    time::Instant as SmolInstant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address,
        Ipv6Packet, TcpPacket,
    },
};
use tokio::sync::{
    mpsc::{self, Receiver, Sender},
    oneshot,
};

use super::packet::PacketBuffer;
use super::tcp_conn::{TcpConnection, TcpConnectionControl, TcpSocketState};
use super::wake::{Wake, WakeReceiver};
use crate::ip_stack::{direct_device::DirectDevice, packet_io::PacketIo, tcp_conn::stack};

mod driver;
mod ingress;
#[cfg(all(unix, test))]
use ingress::should_filter_packet;
use ingress::{StackPacket, read_ingress_batch};
type PendingResponses = Arc<Mutex<Option<Receiver<PacketBuffer>>>>;
type Admission = Arc<tokio::sync::Semaphore>;
type Permit = tokio::sync::OwnedSemaphorePermit;
#[derive(Clone)]
pub(super) struct StackConfig {
    pub mtu: u16,
    pub tcp_enabled: bool,
    pub udp_enabled: bool,
    pub icmp_enabled: bool,
    pub resource_limits: crate::resources::PacketResourceLimits,
}

pub const PACKET_QUEUE_CAPACITY: usize = 64;
const UDP_INGRESS_QUEUE_CAPACITY: usize = 128;

/// Tracks socket info including addresses for proper cleanup.
struct SocketInfo {
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    control: Arc<TcpConnectionControl>,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    pending: Option<NewTcpConnection>,
}

impl SocketInfo {
    fn pump(
        &mut self,
        handle: SocketHandle,
        socket: &mut TcpSocket<'_>,
        accepted: &mpsc::UnboundedSender<NewTcpConnection>,
        now: SmolInstant,
    ) {
        if matches!(socket.state(), TcpState::Established | TcpState::CloseWait)
            && let Some(connection) = self.pending.take()
        {
            socket.set_timeout(Some(stack::TCP_PEER_SILENCE_TIMEOUT));
            let _ = accepted.send(connection);
        }
        stack::pump_tcp(handle, socket, &self.control, now);
    }
}

impl Drop for SocketInfo {
    fn drop(&mut self) {
        self.control.set_closed();
    }
}

/// Information about a new TCP connection from the stack.
pub struct NewTcpConnection {
    pub connection: TcpConnection,
    pub source_addr: SocketAddr,
    pub remote_addr: SocketAddr,
}

impl StackChannels {
    fn new(
        admission: Option<Admission>,
        udp: Sender<PacketBuffer>,
        tcp: mpsc::UnboundedSender<NewTcpConnection>,
        ready: oneshot::Sender<()>,
    ) -> Self {
        Self {
            admission,
            udp,
            tcp,
            ready: Some(ready),
        }
    }
}
struct StackChannels {
    admission: Option<Arc<tokio::sync::Semaphore>>,
    udp: Sender<PacketBuffer>,
    tcp: mpsc::UnboundedSender<NewTcpConnection>,
    ready: Option<oneshot::Sender<()>>,
}

/// Direct TCP Stack Manager.
///
/// Runs smoltcp on a dedicated worker using the platform packet adapter.
pub struct TcpStackDirect {
    /// Handle to the stack thread
    thread_handle: Option<JoinHandle<()>>,
    wake: Wake,
    /// Flag to signal thread shutdown
    running: Arc<AtomicBool>,
    /// Receiver for UDP packets (filtered from TUN by the stack thread)
    udp_rx: Option<Receiver<PacketBuffer>>,
    tcp_rx: Option<mpsc::UnboundedReceiver<NewTcpConnection>>,
    ready: Option<oneshot::Receiver<()>>,
    completion: oneshot::Receiver<io::Result<()>>,
    /// Receiver waiting for handoff to the stack thread.
    pending_udp_response_rx: PendingResponses,
}

impl Drop for TcpStackDirect {
    fn drop(&mut self) {
        // Signal thread to stop
        self.running.store(false, Ordering::Relaxed);
        self.wake.notify();

        // Wait for thread to finish
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

impl TcpStackDirect {
    pub(super) fn with_device(
        device: impl PacketIo,
        config: StackConfig,
        admission: Option<Arc<tokio::sync::Semaphore>>,
    ) -> io::Result<Self> {
        Self::with_device_and_wake(device, config, admission, Wake::new()?)
    }

    pub(super) fn with_device_and_wake(
        device: impl PacketIo,
        config: StackConfig,
        admission: Option<Arc<tokio::sync::Semaphore>>,
        (wake, wake_rx): (Wake, WakeReceiver),
    ) -> io::Result<Self> {
        let (mut stack, channels, completion_tx) = Self::channels(wake, admission);
        let worker = driver::Worker {
            channels,
            running: stack.running.clone(),
            pending: stack.pending_udp_response_rx.clone(),
            wake: stack.wake.clone(),
            reader: wake_rx,
        };
        stack.thread_handle = Some(worker.spawn(device, config, completion_tx)?);
        Ok(stack)
    }
    fn channels(
        wake: Wake,
        admission: Option<Admission>,
    ) -> (Self, StackChannels, oneshot::Sender<io::Result<()>>) {
        let (udp_tx, udp_rx) = mpsc::channel(UDP_INGRESS_QUEUE_CAPACITY);
        let (tcp_tx, tcp_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (completion_tx, completion) = oneshot::channel();
        let channels = StackChannels::new(admission, udp_tx, tcp_tx, ready_tx);
        let stack = Self {
            thread_handle: None,
            wake,
            running: Arc::new(AtomicBool::new(true)),
            udp_rx: Some(udp_rx),
            tcp_rx: Some(tcp_rx),
            ready: Some(ready_rx),
            completion,
            pending_udp_response_rx: Arc::new(Mutex::new(None)),
        };
        (stack, channels, completion_tx)
    }

    pub fn wake_handle(&self) -> Wake {
        self.wake.clone()
    }

    /// Take the receiver for UDP packets (filtered from TUN by the stack).
    pub fn take_udp_rx(&mut self) -> Option<Receiver<PacketBuffer>> {
        self.udp_rx.take()
    }

    pub fn take_tcp_rx(&mut self) -> Option<mpsc::UnboundedReceiver<NewTcpConnection>> {
        self.tcp_rx.take()
    }

    pub async fn ready(&mut self) -> io::Result<()> {
        let ready = self.ready.take().expect("stack readiness already consumed");
        if ready.await.is_err() {
            self.finished().await?;
            return Err(io::Error::other("TUN stack stopped during initialization"));
        }
        Ok(())
    }

    pub async fn finished(&mut self) -> io::Result<()> {
        (&mut self.completion)
            .await
            .map_err(|_| io::Error::other("TUN stack lost its completion result"))?
    }

    /// Set the channel for UDP responses to write back to TUN.
    pub fn set_udp_response_tx(&mut self, rx: Receiver<PacketBuffer>) {
        if let Ok(mut pending) = self.pending_udp_response_rx.lock() {
            *pending = Some(rx);
        }
        self.wake.notify();
    }

    /// Check if the stack thread is still running.
    #[cfg(all(unix, test))]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

const MAX_PACKET_BATCH: usize = 64;
const MAX_EGRESS_SWEEPS: usize = 8;

struct FlowInput<'a> {
    config: &'a StackConfig,
    admission: Option<&'a Admission>,
    wake: &'a Wake,
}
struct PendingOpen {
    incoming: CreatedTcpConnection,
    permit: Option<Permit>,
}
struct TcpFlows {
    set: SocketSet<'static>,
    sockets: HashMap<SocketHandle, SocketInfo>,
    active: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
}

impl TcpFlows {
    fn ingest(
        &mut self,
        iface: &mut Interface,
        device: &mut DirectDevice<impl PacketIo>,
        (packet, flow): StackPacket,
        input: &FlowInput<'_>,
    ) -> io::Result<()> {
        let known = flow.and_then(|(src, dst, _)| self.active.get(&(src, dst)).copied());
        let incoming = match (flow, known) {
            (Some((src, dst, true)), None) => {
                let Ok(permit) = self.admit(input) else {
                    return Ok(());
                };
                self.listen(src, dst, input, permit)
            }
            _ => None,
        };
        self.poll_packet(iface, device, packet)?;
        if let Some(open) = incoming {
            self.register(open);
        } else if let Some(handle) = known {
            self.remove_reset_open(handle);
        }
        Ok(())
    }

    fn poll_packet(
        &mut self,
        iface: &mut Interface,
        device: &mut DirectDevice<impl PacketIo>,
        packet: PacketBuffer,
    ) -> io::Result<()> {
        device.store_packet(packet);
        iface.poll_ingress_single(stack_now(), device, &mut self.set);
        if let Some(error) = device.take_send_error() {
            return Err(error);
        }
        Ok(())
    }

    fn admit(&self, input: &FlowInput<'_>) -> Result<Option<Permit>, ()> {
        let limit = input.config.resource_limits.tcp_connection_limit();
        if limit.is_some_and(|limit| self.sockets.len() >= limit) {
            return Err(());
        }
        input
            .admission
            .map(|pool| pool.clone().try_acquire_owned().map_err(|_| ()))
            .transpose()
    }
    fn listen(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        input: &FlowInput<'_>,
        permit: Option<Permit>,
    ) -> Option<PendingOpen> {
        let buffer = input.config.resource_limits.tcp_buffer_size;
        let incoming = create_tcp_connection(src, dst, &mut self.set, input.wake, buffer)?;
        Some(PendingOpen { incoming, permit })
    }
    fn register(&mut self, PendingOpen { incoming, permit }: PendingOpen) {
        let handle = incoming.handle;
        // Admission follows smoltcp's TCP flag and option validation.
        if self.set.get::<TcpSocket>(handle).state() != TcpState::SynReceived {
            self.set.remove(handle);
            return;
        }
        let src_addr = incoming.connection.source_addr;
        let dst_addr = incoming.connection.remote_addr;
        self.sockets.insert(
            handle,
            SocketInfo {
                _permit: permit,
                control: incoming.control,
                src_addr,
                dst_addr,
                pending: Some(incoming.connection),
            },
        );
        self.active.insert((src_addr, dst_addr), handle);
    }

    fn remove_reset_open(&mut self, handle: SocketHandle) {
        let socket = self.set.get::<TcpSocket>(handle);
        if matches!(socket.state(), TcpState::Listen | TcpState::Closed)
            && socket.remote_endpoint().is_none()
        {
            // A reset passive open must not capture another peer later in this batch.
            self.set.remove(handle);
            if let Some(info) = self.sockets.remove(&handle) {
                self.active.remove(&(info.src_addr, info.dst_addr));
            }
        }
    }
}

fn flush_stack_egress(
    iface: &mut Interface,
    device: &mut DirectDevice<impl PacketIo>,
    sockets: &mut SocketSet<'_>,
) -> io::Result<()> {
    // Amortizes loop overhead without starving later sockets or draining indefinitely.
    for _ in 0..MAX_EGRESS_SWEEPS {
        let result = iface.poll_egress(stack_now(), device, sockets);
        if let Some(error) = device.take_send_error() {
            return Err(error);
        }
        if result == smoltcp::iface::PollResult::None {
            break;
        }
    }
    Ok(())
}

fn stack_now() -> SmolInstant {
    std::time::Instant::now().into()
}

fn reconcile_sockets(
    sockets: &mut HashMap<SocketHandle, SocketInfo>,
    socket_set: &mut SocketSet<'_>,
    active_connections: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
) -> bool {
    let mut has_local_work = false;
    sockets.retain(|handle, info| {
        let socket = socket_set.get::<TcpSocket>(*handle);
        let is_closed = socket.state() == TcpState::Closed;
        // Timer expiry can close a socket without poll_egress reporting progress.
        // A retained tuple on a closed socket still needs its reset dispatched.
        if is_closed && socket.remote_endpoint().is_none() {
            active_connections.remove(&(info.src_addr, info.dst_addr));
            socket_set.remove(*handle);
            return false;
        }
        has_local_work |= pending_io(socket, &info.control, is_closed);
        true
    });
    has_local_work
}
fn pending_io(socket: &TcpSocket<'_>, control: &TcpConnectionControl, is_closed: bool) -> bool {
    (!is_closed && control.should_abort())
        || (socket.can_recv() && !control.recv_buffer_full())
        || (socket.can_send() && !control.send_buffer_empty())
        || (!is_closed
            && control.send_state() == TcpSocketState::Close
            && control.send_buffer_empty()
            && socket.send_queue() == 0)
}

struct CreatedTcpConnection {
    handle: SocketHandle,
    connection: NewTcpConnection,
    control: Arc<TcpConnectionControl>,
}

/// Create a new TCP connection in the smoltcp stack.
fn create_tcp_connection(
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    socket_set: &mut SocketSet<'static>,
    wake: &Wake,
    buffer_size: usize,
) -> Option<CreatedTcpConnection> {
    let socket = listening_socket(dst_addr, buffer_size)?;

    debug!("Creating TCP connection: {} -> {}", src_addr, dst_addr);

    let control = Arc::new(TcpConnectionControl::new(buffer_size, buffer_size));

    let handle = socket_set.add(socket);
    let connection = TcpConnection::new(control.clone(), wake.clone());

    Some(CreatedTcpConnection {
        handle,
        connection: NewTcpConnection {
            connection,
            source_addr: src_addr,
            remote_addr: dst_addr,
        },
        control,
    })
}

fn listening_socket(dst_addr: SocketAddr, buffer_size: usize) -> Option<TcpSocket<'static>> {
    let mut socket = stack::tcp_socket(buffer_size);
    socket.set_timeout(Some(stack::TCP_HANDSHAKE_TIMEOUT));

    if let Err(e) = socket.listen(dst_addr) {
        warn!("Failed to listen on socket for {}: {:?}", dst_addr, e);
        return None;
    }
    Some(socket)
}

#[cfg(all(unix, test))]
mod tests;
