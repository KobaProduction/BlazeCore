//! Owns the queued IP stack and exposes its packet and connection channels.

mod device;
mod echo;
mod flows;
mod frame;
mod worker;

use super::{packet::PacketBuffer, tcp_conn::TcpConnection, udp::UdpConnection, wake::Wake};
use crate::{atomic::AtomicU64, resources::PacketResourceLimits};
use device::QueueDevice;
use smoltcp::time::Instant;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

pub(crate) const QUEUE_CAPACITY: usize = 64;

enum Command {
    Tcp(SocketAddr, oneshot::Sender<io::Result<TcpConnection>>),
    Udp(SocketAddr, oneshot::Sender<io::Result<UdpConnection>>),
}

#[derive(Clone)]
pub(crate) struct StackHandle {
    commands: mpsc::Sender<Command>,
    probes: Arc<echo::Probes>,
    replies: mpsc::Sender<PacketBuffer>,
    pub wake: Wake,
    running: Arc<AtomicBool>,
}

struct WakeOnDrop(Wake);
impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify();
    }
}

impl StackHandle {
    async fn send(&self, command: Command) -> io::Result<()> {
        if !self.running.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.commands
            .send(command)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        self.wake.notify();
        Ok(())
    }
    pub async fn connect(&self, target: SocketAddr) -> io::Result<TcpConnection> {
        let (tx, rx) = oneshot::channel();
        let _cancel = WakeOnDrop(self.wake.clone());
        tokio::time::timeout(Duration::from_secs(30), async {
            self.send(Command::Tcp(target, tx)).await?;
            rx.await
                .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard TCP connect timed out"))?
    }
    pub async fn echo(
        &self,
        local: IpAddr,
        remote: IpAddr,
        timeout: Duration,
    ) -> io::Result<Duration> {
        if !self.running.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        echo::measure(
            &self.probes,
            &self.replies,
            &self.wake,
            local,
            remote,
            timeout,
        )
        .await
    }

    pub async fn open_udp(&self, target: SocketAddr) -> io::Result<UdpConnection> {
        let (tx, rx) = oneshot::channel();
        let _cancel = WakeOnDrop(self.wake.clone());
        self.send(Command::Udp(target, tx)).await?;
        rx.await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?
    }
}

pub(crate) struct AcceptedTcp {
    pub peer: crate::ip_stack::packet::PeerBinding,
    pub connection: TcpConnection,
    pub source: SocketAddr,
    pub target: SocketAddr,
}

pub(crate) struct PacketStack {
    thread: Option<thread::JoinHandle<()>>,
    pub handle: StackHandle,
    pub input: mpsc::Sender<PacketBuffer>,
    pub output: Option<mpsc::Receiver<PacketBuffer>>,
    pub tcp: Option<mpsc::Receiver<AcceptedTcp>>,
    pub udp: Option<mpsc::Receiver<PacketBuffer>>,
    pub replies: mpsc::Sender<PacketBuffer>,
    pub done: oneshot::Receiver<()>,
    pub drops: Arc<AtomicU64>,
    pub counts: Arc<FlowCounts>,
}

#[derive(Default)]
pub(crate) struct FlowCounts {
    pub tcp: AtomicUsize,
    pub outbound_udp: AtomicUsize,
}

impl Drop for PacketStack {
    fn drop(&mut self) {
        self.handle.running.store(false, Ordering::Release);
        self.handle.wake.notify();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.counts.tcp.store(0, Ordering::Relaxed);
        self.counts.outbound_udp.store(0, Ordering::Relaxed);
    }
}

impl PacketStack {
    pub fn new(
        addresses: Vec<IpAddr>,
        mtu: u16,
        inbound: bool,
        limits: PacketResourceLimits,
    ) -> io::Result<Self> {
        limits.validate()?;
        let (mut stack, worker) = Worker::setup(mtu, &limits)?;
        let settings = worker::Settings {
            addresses,
            inbound,
            limits,
        };
        let thread = thread::Builder::new()
            .name("blazecore-wireguard-stack".into())
            .spawn(move || worker.start(settings))?;
        stack.thread = Some(thread);
        Ok(stack)
    }
}
struct Stop(Arc<AtomicBool>);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
struct Worker {
    device: QueueDevice,
    channels: worker::Channels,
    state: worker::State,
    done: oneshot::Sender<()>,
}
struct StackChannels {
    input: mpsc::Sender<PacketBuffer>,
    tcp: mpsc::Receiver<AcceptedTcp>,
    udp: mpsc::Receiver<PacketBuffer>,
    replies: mpsc::Sender<PacketBuffer>,
    commands: mpsc::Sender<Command>,
}
impl StackChannels {
    fn pair(
        limits: &PacketResourceLimits,
        wake_rx: super::wake::WakeReceiver,
    ) -> (Self, worker::Channels) {
        let (input, input_rx) = mpsc::channel(QUEUE_CAPACITY);
        let accept_capacity = limits
            .tcp_connection_limit()
            .map_or(QUEUE_CAPACITY, |limit| limit.max(QUEUE_CAPACITY));
        let (tcp_tx, tcp) = mpsc::channel(accept_capacity);
        let (udp_tx, udp) = mpsc::channel(QUEUE_CAPACITY);
        let (replies, replies_rx) = mpsc::channel(QUEUE_CAPACITY);
        let (commands, command_rx) = mpsc::channel(QUEUE_CAPACITY);
        let worker = worker::Channels {
            wake_rx,
            input: input_rx,
            replies: replies_rx,
            commands: command_rx,
            accepted: tcp_tx,
            inbound_udp: udp_tx,
        };
        (Self::new(input, tcp, udp, replies, commands), worker)
    }
    fn new(
        input: mpsc::Sender<PacketBuffer>,
        tcp: mpsc::Receiver<AcceptedTcp>,
        udp: mpsc::Receiver<PacketBuffer>,
        replies: mpsc::Sender<PacketBuffer>,
        commands: mpsc::Sender<Command>,
    ) -> Self {
        Self {
            input,
            tcp,
            udp,
            replies,
            commands,
        }
    }
}
impl Worker {
    fn setup(mtu: u16, limits: &PacketResourceLimits) -> io::Result<(PacketStack, Self)> {
        let (wake, wake_rx) = Wake::new()?;
        let (channels, worker) = StackChannels::pair(limits, wake_rx);
        let (output_tx, output) = mpsc::channel(QUEUE_CAPACITY);
        let (done_tx, done) = oneshot::channel();
        let stack = Self::stack(channels, output, done, wake.clone());
        let state = worker::State {
            running: stack.handle.running.clone(),
            wake,
            counts: stack.counts.clone(),
        };
        let device = Self::device(output_tx, &stack, mtu);
        let worker = Self {
            device,
            channels: worker,
            state,
            done: done_tx,
        };
        Ok((stack, worker))
    }

    fn device(output_tx: mpsc::Sender<PacketBuffer>, stack: &PacketStack, mtu: u16) -> QueueDevice {
        QueueDevice {
            owners: Default::default(),
            packet: None,
            output: output_tx,
            probes: stack.handle.probes.clone(),
            mtu: mtu as usize,
            drops: stack.drops.clone(),
        }
    }
    fn stack(
        channels: StackChannels,
        output: mpsc::Receiver<PacketBuffer>,
        done: oneshot::Receiver<()>,
        wake: Wake,
    ) -> PacketStack {
        let handle = StackHandle {
            commands: channels.commands,
            probes: Arc::default(),
            replies: channels.replies.clone(),
            wake,
            running: Arc::new(AtomicBool::new(true)),
        };
        PacketStack {
            thread: None,
            handle,
            input: channels.input,
            output: Some(output),
            tcp: Some(channels.tcp),
            udp: Some(channels.udp),
            replies: channels.replies,
            done,
            drops: Arc::new(AtomicU64::new(0)),
            counts: Arc::default(),
        }
    }
    fn start(self, settings: worker::Settings) {
        let _stop = Stop(self.state.running.clone());
        worker::run(self.device, settings, self.channels, self.state);
        let _ = self.done.send(());
    }
}

fn now() -> Instant {
    std::time::Instant::now().into()
}

#[cfg(test)]
mod tests;
