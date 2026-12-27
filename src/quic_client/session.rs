use std::{collections::HashMap, io, sync::Arc, time::Duration};

use tokio::sync::watch;
use tokio_util::task::AbortOnDropHandle;

use super::{Protocol, hysteria2, tuic, udp};
use crate::tcp::carrier_dialer::{CarrierDialer, QuicCarrier, RouteKey, RouteNetwork};

mod retirement;
use retirement::Drains;

pub(super) const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

// Exposes the inner io::Error to resource-exhaustion checks; Arc's Error impl skips it.
#[derive(Clone, Debug)]
struct Failure(Arc<io::Error>);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

type Outcome = Option<Result<Arc<Generation>, Failure>>;

struct Slot {
    network: Option<RouteNetwork>,
    result: watch::Receiver<Outcome>,
    task: AbortOnDropHandle<()>,
}

impl Slot {
    fn reusable(&self, udp: bool) -> bool {
        if self
            .network
            .as_ref()
            .is_some_and(|network| !network.is_current())
        {
            return false;
        }
        match &*self.result.borrow() {
            Some(Ok(generation)) => {
                generation.connection().close_reason().is_none()
                    && (!udp || !generation.registry.lock().exhausted())
            }
            Some(Err(_)) => false,
            None => !self.task.is_finished(),
        }
    }
}

type Slots = parking_lot::Mutex<HashMap<RouteKey, Slot>>;

#[derive(Default)]
pub(super) struct Pool {
    drains: Drains,
    slots: Arc<Slots>,
}

impl Pool {
    pub async fn get(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        protocol: &Protocol,
        udp: bool,
    ) -> io::Result<Arc<Generation>> {
        let mut receiver = {
            let mut slots = self.slots.lock();
            slots.retain(|_, slot| slot.reusable(udp));
            let slot = slots
                .entry(dialer.route_key().clone())
                .or_insert_with(|| self.spawn_slot(dialer, protocol.clone()));
            slot.result.clone()
        };
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result.map_err(|error| io::Error::new(error.0.kind(), error));
            }
            receiver.changed().await.map_err(|_| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "QUIC client retired")
            })?;
        }
    }

    fn spawn_slot(&self, dialer: Arc<dyn CarrierDialer>, protocol: Protocol) -> Slot {
        let (sender, result) = watch::channel(None);
        let slots = Arc::downgrade(&self.slots);
        let key = dialer.route_key().clone();
        let network = dialer.network();
        let lease = network.clone();
        let drains = self.drains.clone();
        let task = tokio::spawn(async move {
            let open = retirement::initialize(dialer, protocol, drains, lease.as_ref());
            let Some((connection, generation)) = publish(open, sender).await else {
                return;
            };
            retirement::watch_connection(connection, lease).await;
            evict(slots, key, generation);
        });
        Slot {
            network,
            result,
            task: AbortOnDropHandle::new(task),
        }
    }
}

async fn publish(
    open: impl std::future::Future<Output = io::Result<Generation>>,
    sender: watch::Sender<Outcome>,
) -> Option<(quinn::Connection, std::sync::Weak<Generation>)> {
    let result = tokio::time::timeout(SETUP_TIMEOUT, open)
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC client setup timed out",
            ))
        })
        .map(Arc::new)
        .map_err(|error| Failure(Arc::new(error)));
    let watcher = result
        .as_ref()
        .ok()
        .map(|generation| (generation.connection().clone(), Arc::downgrade(generation)));
    let _ = sender.send(Some(result));
    watcher
}

fn evict(slots: std::sync::Weak<Slots>, key: RouteKey, generation: std::sync::Weak<Generation>) {
    let Some(slots) = slots.upgrade() else {
        return;
    };
    let mut slots = slots.lock();
    let is_current = slots.get(&key).is_some_and(|slot| {
        matches!(&*slot.result.borrow(), Some(Ok(current))
            if Arc::downgrade(current).ptr_eq(&generation))
    });
    if is_current {
        slots.remove(&key);
    }
}

pub(super) struct Generation {
    carrier: QuicCarrier,
    pub protocol: Protocol,
    pub udp_enabled: bool,
    pub registry: Arc<parking_lot::Mutex<udp::Registry>>,
    pub dissociate: Option<tokio::sync::mpsc::Sender<tuic::Dissociate>>,
    pub commands: Option<tuic::CommandWriter>,
    tasks: Vec<AbortOnDropHandle<()>>,
    initialized: bool,
    // Retains pointer-based route identities for the entire pooled lifetime.
    dialer: Arc<dyn CarrierDialer>,
    drains: Drains,
}

fn maximum_association_id(protocol: &Protocol) -> u64 {
    match protocol {
        Protocol::Hysteria2(_) => u32::MAX as u64,
        Protocol::Tuic(_) => u16::MAX as u64,
    }
}

impl Generation {
    async fn open(
        dialer: Arc<dyn CarrierDialer>,
        protocol: Protocol,
        drains: Drains,
    ) -> io::Result<Self> {
        let carrier = drains.connect(&dialer).await?;
        let maximum = maximum_association_id(&protocol);
        let mut generation = Self {
            carrier,
            protocol,
            udp_enabled: false,
            registry: Arc::new(parking_lot::Mutex::new(udp::Registry::new(maximum))),
            dissociate: None,
            commands: None,
            tasks: Vec::new(),
            initialized: false,
            dialer,
            drains,
        };
        generation.authenticate().await?;
        generation.receive();
        Ok(generation)
    }

    async fn authenticate(&mut self) -> io::Result<()> {
        match &self.protocol {
            Protocol::Hysteria2(config) => {
                let (enabled, task) = hysteria2::authenticate(self.connection(), config).await?;
                self.udp_enabled = config.udp_enabled && enabled;
                self.tasks.push(task);
            }
            Protocol::Tuic(config) => {
                let commands = tuic::CommandWriter::new(self.connection().clone());
                tuic::authenticate(&commands, config).await?;
                self.udp_enabled = config.udp_enabled;
                self.start_tuic(commands, config.heartbeat_interval_secs)?;
            }
        }
        Ok(())
    }

    fn start_tuic(&mut self, commands: tuic::CommandWriter, heartbeat: u64) -> io::Result<()> {
        if self.connection().max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUIC requires QUIC datagrams for heartbeat",
            ));
        }
        let heartbeat = tuic::heartbeat(self.connection().clone(), heartbeat);
        self.tasks
            .push(AbortOnDropHandle::new(tokio::spawn(heartbeat)));
        let (sender, receiver) = tokio::sync::mpsc::channel(64);
        self.dissociate = Some(sender);
        let dissociate = tuic::dissociate_loop(commands.clone(), receiver);
        self.tasks
            .push(AbortOnDropHandle::new(tokio::spawn(dissociate)));
        self.commands = Some(commands);
        Ok(())
    }

    fn receive(&mut self) {
        let receive = udp::receive(
            self.connection().clone(),
            self.registry.clone(),
            matches!(self.protocol, Protocol::Tuic(_)),
        );
        self.tasks
            .push(AbortOnDropHandle::new(tokio::spawn(receive)));
        self.initialized = true;
    }

    fn drain(&mut self, runtime: tokio::runtime::Handle) {
        let connection = self.connection().clone();
        let endpoint = self.carrier._endpoint.clone();
        let tasks = std::mem::take(&mut self.tasks);
        let retiring = self.drains.track(self.dialer.network());
        runtime.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), connection.closed()).await;
            connection.close(0u32.into(), b"client retired");
            drop((tasks, connection));
            if let Some(guard) = retiring {
                let _ = tokio::time::timeout(Duration::from_secs(3), endpoint.wait_idle()).await;
                drop(guard);
            }
        });
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.carrier.connection
    }
}

impl Drop for Generation {
    fn drop(&mut self) {
        self.registry.lock().close();
        if self.initialized
            && self.connection().close_reason().is_none()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // Retiring a route must not discard FIN/data already accepted by
            // Quinn. One bounded drain task per generation retains its endpoint
            // and protocol drivers, rather than spawning a task per stream.
            self.drain(runtime);
            return;
        }
        self.carrier
            .connection
            .close(0u32.into(), b"client retired");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        async_stream::AsyncStream,
        config::quic_client::{Hysteria2ClientConfig, Secret},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct Stalled {
        key: RouteKey,
        started: AtomicUsize,
        done: tokio::sync::Notify,
    }
    #[derive(Debug)]
    struct Panics(RouteKey);
    #[async_trait::async_trait]
    impl CarrierDialer for Panics {
        fn route_key(&self) -> &RouteKey {
            &self.0
        }
        async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
            unreachable!()
        }
        async fn open_quic(&self) -> io::Result<QuicCarrier> {
            panic!("test initializer panic")
        }
    }

    #[async_trait::async_trait]
    impl CarrierDialer for Stalled {
        fn route_key(&self) -> &RouteKey {
            &self.key
        }
        async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
            unreachable!()
        }
        async fn open_quic(&self) -> io::Result<QuicCarrier> {
            self.started.fetch_add(1, Ordering::SeqCst);
            self.done.notified().await;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test auth rejected",
            ))
        }
    }
    fn protocol() -> Protocol {
        Protocol::Hysteria2(Hysteria2ClientConfig {
            password: Secret("test".into()),
            obfs: None,
            hopping: None,
            udp_enabled: true,
        })
    }

    fn stalled() -> Arc<Stalled> {
        Arc::new(Stalled {
            key: RouteKey(vec![1]),
            started: AtomicUsize::new(0),
            done: tokio::sync::Notify::new(),
        })
    }

    #[tokio::test]
    async fn panicked_initializers_do_not_poison_routes() {
        let pool = Pool::default();
        let protocol = protocol();
        assert!(
            pool.get(Arc::new(Panics(RouteKey(vec![1]))), &protocol, false)
                .await
                .is_err()
        );
        let dialer = stalled();
        let mut retry = Box::pin(pool.get(dialer.clone(), &protocol, false));
        assert!(futures::poll!(&mut retry).is_pending());
        tokio::task::yield_now().await;
        assert_eq!(dialer.started.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancellation_does_not_cancel_shared_initialization_and_failures_retry() {
        let pool = Pool::default();
        let protocol = protocol();
        let dialer = stalled();
        let mut first = Box::pin(pool.get(dialer.clone(), &protocol, false));
        assert!(futures::poll!(&mut first).is_pending());
        tokio::task::yield_now().await;
        drop(first);
        let mut second = Box::pin(pool.get(dialer.clone(), &protocol, false));
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(dialer.started.load(Ordering::SeqCst), 1);
        dialer.done.notify_one();
        assert_eq!(
            second.await.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut third = Box::pin(pool.get(dialer.clone(), &protocol, false));
        assert!(futures::poll!(&mut third).is_pending());
        tokio::task::yield_now().await;
        assert_eq!(dialer.started.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn initialization_has_a_deadline_even_without_waiters() {
        let pool = Pool::default();
        let dialer = stalled();
        assert_eq!(
            pool.get(dialer, &protocol(), false)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
