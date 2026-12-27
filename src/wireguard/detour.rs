use super::MAX_DATAGRAM;
use crate::atomic::AtomicU64;
use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::Poll,
    time::Duration,
};

use futures::future::poll_fn;
use parking_lot::Mutex;
use tokio::{
    io::ReadBuf,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    address::NetLocation, async_stream::AsyncMessageStream, client_proxy_chain::ClientProxyChain,
    resolver::Resolver, resources::NetworkRevision,
};

const QUEUE_CAPACITY: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(10);
const STABLE_ASSOCIATION: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(30);

type Destination = Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>;

#[derive(Clone)]
pub(super) struct Sender {
    destinations: Arc<HashMap<SocketAddr, Destination>>,
    drops: Arc<AtomicU64>,
}

pub(super) struct Receiver {
    incoming: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    _cancel: DropGuard,
}

impl Sender {
    pub fn send_to(&self, packet: &[u8], target: SocketAddr) -> io::Result<()> {
        let destination = self.destinations.get(&target).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard detour target is not configured",
            )
        })?;
        let outgoing = destination.lock();
        let sent = packet.len() <= MAX_DATAGRAM
            && outgoing
                .as_ref()
                .is_some_and(|queue| queue.try_send(packet.to_vec()).is_ok());
        if !sent {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl Receiver {
    pub async fn recv_datagram(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        self.incoming
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe.into())
    }
}

mod relay;

pub(super) struct Settings {
    pub(super) name: String,
    pub(super) chain: Arc<ClientProxyChain>,
    pub(super) resolver: Arc<dyn Resolver>,
    pub(super) drops: Arc<AtomicU64>,
    pub(super) network: NetworkRevision,
}
pub(super) fn start(
    settings: Settings,
    targets: impl Iterator<Item = SocketAddr>,
) -> (Sender, Receiver, oneshot::Receiver<()>) {
    let cancel = CancellationToken::new();
    let (incoming, received) = mpsc::channel(QUEUE_CAPACITY);
    let (closed, released) = oneshot::channel();
    let (destinations, workers) = spawn_workers(&settings, targets, incoming);
    tokio::spawn(supervise(settings.name, cancel.clone(), workers, closed));
    (
        Sender {
            destinations: Arc::new(destinations),
            drops: settings.drops,
        },
        Receiver {
            incoming: received,
            _cancel: cancel.drop_guard(),
        },
        released,
    )
}

type Incoming = mpsc::Sender<(Vec<u8>, SocketAddr)>;
impl Settings {
    fn worker(&self, target: SocketAddr, destination: Destination, incoming: Incoming) -> Worker {
        Worker {
            name: self.name.clone(),
            target,
            chain: self.chain.clone(),
            resolver: self.resolver.clone(),
            destination,
            incoming,
            drops: self.drops.clone(),
            network: self.network.clone(),
        }
    }
}
fn spawn_workers(
    settings: &Settings,
    targets: impl Iterator<Item = SocketAddr>,
    incoming: Incoming,
) -> (HashMap<SocketAddr, Destination>, JoinSet<()>) {
    let mut destinations = HashMap::new();
    let mut workers = JoinSet::new();
    for target in targets {
        let Entry::Vacant(entry) = destinations.entry(target) else {
            continue;
        };
        let destination = Arc::new(Mutex::new(None));
        entry.insert(destination.clone());
        let worker = settings.worker(target, destination, incoming.clone());
        workers.spawn(crate::control::url_test::BACKGROUND.scope((), worker.run()));
    }
    (destinations, workers)
}

async fn supervise(
    name: String,
    shutdown: CancellationToken,
    mut workers: JoinSet<()>,
    closed: oneshot::Sender<()>,
) {
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => {},
        _result = workers.join_next() => {
            log::error!("WireGuard endpoint {name} outer worker stopped unexpectedly: {_result:?}");
        }
    }
    workers.shutdown().await;
    let _ = closed.send(());
}
struct Worker {
    name: String,
    target: SocketAddr,
    chain: Arc<ClientProxyChain>,
    resolver: Arc<dyn Resolver>,
    destination: Destination,
    incoming: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    drops: Arc<AtomicU64>,
    network: NetworkRevision,
}

impl Worker {
    async fn run(self) {
        let mut backoff = MIN_BACKOFF;
        loop {
            let checkpoint = self.network.checkpoint();
            let Some((error, was_stable)) = self.association(checkpoint).await else {
                backoff = MIN_BACKOFF;
                continue;
            };
            if was_stable {
                backoff = MIN_BACKOFF;
            }
            backoff = self.retry(checkpoint, error, backoff).await;
        }
    }
    async fn association(
        &self,
        checkpoint: crate::resources::NetworkCheckpoint,
    ) -> Option<(io::Error, bool)> {
        let mut queue = None;
        let outcome = tokio::select! {
            biased;
            _ = self.network.changed_from(checkpoint) => None,
            _result = self.run_association(&mut queue) => Some(_result),
        };
        // Remove the sender before releasing the queue so new packets cannot enter it.
        self.destination.lock().take();
        if let Some(queue) = queue {
            self.drops.fetch_add(queue.len() as u64, Ordering::Relaxed);
        }
        outcome
    }
    async fn retry(
        &self,
        checkpoint: crate::resources::NetworkCheckpoint,
        error: io::Error,
        backoff: Duration,
    ) -> Duration {
        log::warn!(
            "WireGuard endpoint {} outer association {} failed: {error}; retry in {backoff:?}",
            self.name,
            self.target
        );
        tokio::select! {
            biased;
            _ = self.network.changed_from(checkpoint) => MIN_BACKOFF,
            _ = sleep(backoff) => (backoff * 2).min(MAX_BACKOFF),
        }
    }
    async fn connect(&self) -> io::Result<Box<dyn AsyncMessageStream>> {
        let target = NetLocation::from_ip_addr(self.target.ip(), self.target.port()).into();
        timeout(
            IO_TIMEOUT,
            self.chain.connect_udp_bidirectional(&self.resolver, target),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "outer association connect timed out",
            )
        })?
    }
    async fn run_association(
        &self,
        queue: &mut Option<mpsc::Receiver<Vec<u8>>>,
    ) -> (io::Error, bool) {
        let mut stream = match self.connect().await {
            Ok(stream) => stream,
            Err(error) => return (error, false),
        };
        log::debug!(
            "WireGuard endpoint {} outer association connected to {}",
            self.name,
            self.target
        );
        let (outgoing, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let queued = queue.insert(receiver);
        *self.destination.lock() = Some(outgoing);
        let started = Instant::now();
        let error = relay::run(self, stream.as_mut(), queued).await;
        (error, started.elapsed() >= STABLE_ASSOCIATION)
    }
}
#[cfg(test)]
mod tests;
