use crate::atomic::AtomicU64;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::RwLock;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

mod owner;
use owner::run_owner;

use super::catalog::Catalog;
use super::flows::FlowRegistry;
use super::selection::{SelectionOwner, SelectionView};
use crate::config::{ControlConfig, ValidatedConfigs};

pub struct Generation {
    pub(crate) shared_inbounds: std::collections::HashSet<String>,
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    pub(crate) wireguard_servers: crate::wireguard::live::Directory,
    pub id: u64,
    pub(crate) managed_inbounds: Option<Arc<crate::inbound_access::ScopedInboundAccess>>,
    pub catalog: Catalog,
    pub rules: Vec<serde_json::Value>,
    pub probes: super::probes::ProbeState,
    pub leaf_udp_support: std::collections::HashMap<String, bool>,
}

impl Generation {
    #[cfg(test)]
    pub(crate) fn for_test(
        id: u64,
        catalog: Catalog,
        probes: super::probes::ProbeState,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            managed_inbounds: None,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            wireguard_servers: Default::default(),
            catalog,
            rules: Vec::new(),
            probes,
            leaf_udp_support: Default::default(),
            shared_inbounds: Default::default(),
        })
    }

    pub(crate) fn scoped_inbound_access(
        &self,
        tag: &str,
    ) -> Option<&crate::inbound_access::InboundAccess> {
        self.managed_inbounds.as_ref()?.get(tag).map(Arc::as_ref)
    }

    pub(crate) fn has_scoped_inbound_access(&self) -> bool {
        self.managed_inbounds.is_some()
    }
}

#[derive(Default)]
struct ActiveGeneration {
    generation: Option<Arc<Generation>>,
    ready: bool,
}

pub struct ControlRuntime {
    pub config: ControlConfig,
    pub flows: Arc<FlowRegistry>,
    pub shutdown: CancellationToken,
    pub activating: AtomicBool,
    pub connections: Arc<tokio::sync::Semaphore>,
    pub subscribers: Arc<tokio::sync::Semaphore>,
    pub probes: Arc<tokio::sync::Semaphore>,
    pub logs: Arc<super::logs::LogHub>,
    active: RwLock<ActiveGeneration>,
    probe_epoch: RwLock<CancellationToken>,
    next_generation: AtomicU64,
    commands: mpsc::Sender<Command>,
    selections: Arc<tokio::sync::Semaphore>,
}

type Reply = oneshot::Sender<io::Result<()>>;

struct SelectionCommand {
    generation: u64,
    group: String,
    member: String,
    preserve: bool,
    reply: Reply,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

enum Command {
    Prepare(Arc<SelectionView>, Reply),
    Begin(Arc<SelectionView>, Reply),
    Publish(Arc<Generation>, Reply),
    Resume(Reply),
    Select(SelectionCommand),
}

pub struct ControlService {
    pub runtime: Arc<ControlRuntime>,
    owner: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ControlService {
    fn drop(&mut self) {
        self.runtime.shutdown.cancel();
        self.runtime.flows.cancel_all();
        if let Some(owner) = &self.owner {
            owner.abort();
        }
    }
}

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "controller is busy or stopped")
}

impl ControlService {
    pub fn new(config: ControlConfig) -> io::Result<Self> {
        let owner = SelectionOwner::new(config.cache_file_path.as_deref())?;
        let (commands, receiver) = mpsc::channel(64);
        let runtime = Arc::new(ControlRuntime::new(config, commands));
        let weak = Arc::downgrade(&runtime);
        let task = tokio::spawn(run_owner(owner, receiver, weak, runtime.shutdown.clone()));
        Ok(Self {
            runtime,
            owner: Some(task),
        })
    }

    pub async fn shutdown(&mut self) {
        self.runtime.shutdown.cancel();
        self.runtime.flows.cancel_all();
        if let Some(owner) = self.owner.take() {
            let _ = owner.await;
        }
    }
}

fn flow_registry(config: &ControlConfig) -> FlowRegistry {
    let connection_notes = config
        .listeners
        .iter()
        .any(|listener| listener.connection_notes);
    if config
        .listeners
        .iter()
        .any(|listener| listener.management_api)
    {
        FlowRegistry::managed(connection_notes)
    } else {
        FlowRegistry::new(connection_notes)
    }
}
impl ControlRuntime {
    fn new(config: ControlConfig, commands: mpsc::Sender<Command>) -> Self {
        let flows = flow_registry(&config);
        Self {
            config,
            flows: Arc::new(flows),
            shutdown: CancellationToken::new(),
            activating: AtomicBool::new(true),
            connections: Arc::new(tokio::sync::Semaphore::new(64)),
            subscribers: Arc::new(tokio::sync::Semaphore::new(16)),
            probes: Arc::new(tokio::sync::Semaphore::new(
                super::probes::PROBE_CONCURRENCY,
            )),
            logs: Arc::new(super::logs::LogHub::new()),
            active: RwLock::default(),
            probe_epoch: RwLock::new(CancellationToken::new()),
            next_generation: AtomicU64::new(1),
            commands,
            selections: Arc::new(tokio::sync::Semaphore::new(64)),
        }
    }
    pub(crate) fn probe_epoch(&self) -> CancellationToken {
        self.probe_epoch.read().clone()
    }

    fn cancel_probes(&self) {
        let mut epoch = self.probe_epoch.write();
        epoch.cancel();
        *epoch = CancellationToken::new();
    }

    pub(crate) fn with_probe_generation<T>(
        &self,
        generation: u64,
        apply: impl FnOnce() -> T,
    ) -> io::Result<T> {
        let active = self.active.read();
        if self.shutdown.is_cancelled()
            || self.activating.load(Ordering::Acquire)
            || active
                .generation
                .as_ref()
                .is_none_or(|active| active.id != generation)
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "probe generation is no longer active",
            ));
        }
        Ok(apply())
    }

    /// Keep publication and activation fenced through the complete synchronous use.
    /// Callers must do no I/O while the active-generation lock is held.
    pub(crate) fn with_ready_generation<T>(
        &self,
        expected: Option<u64>,
        use_active: impl FnOnce(&Generation) -> T,
    ) -> io::Result<T> {
        let active = self.active.read();
        let generation = active
            .generation
            .as_deref()
            .filter(|_| active.ready)
            .ok_or_else(unavailable)?;
        if self.shutdown.is_cancelled() || self.activating.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        if expected.is_some_and(|expected| expected != generation.id) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "active configuration generation changed",
            ));
        }
        Ok(use_active(generation))
    }

    async fn request(&self, make: impl FnOnce(Reply) -> Command) -> io::Result<()> {
        let (reply, received) = oneshot::channel();
        tokio::select! {
            _result = self.commands.send(make(reply)) => _result.map_err(|_| unavailable())?,
            _ = self.shutdown.cancelled() => return Err(unavailable()),
        }
        tokio::select! {
            _result = received => _result.map_err(|_| unavailable())?,
            _ = self.shutdown.cancelled() => Err(unavailable()),
        }
    }

    pub fn generation(&self) -> io::Result<Arc<Generation>> {
        self.active
            .read()
            .generation
            .clone()
            .ok_or_else(unavailable)
    }

    pub(crate) fn readiness(&self) -> (Option<u64>, bool) {
        let active = self.active.read();
        (
            active.generation.as_ref().map(|generation| generation.id),
            active.ready && !self.shutdown.is_cancelled(),
        )
    }

    pub(crate) fn commit_readiness(
        &self,
        generation: u64,
        publish: impl FnOnce(),
    ) -> io::Result<()> {
        let mut active = self.active.write();
        if self.shutdown.is_cancelled()
            || self.activating.load(Ordering::Acquire)
            || active
                .generation
                .as_ref()
                .is_none_or(|active| active.id != generation)
        {
            return Err(unavailable());
        }
        publish();
        active.ready = true;
        Ok(())
    }

    pub(crate) fn withdraw_readiness(&self) {
        self.active.write().ready = false;
    }

    #[cfg(test)]
    pub async fn select(&self, generation: u64, group: String, member: String) -> io::Result<()> {
        self.select_with_policy(generation, group, member, false)
            .await
    }

    pub(crate) async fn select_with_policy(
        &self,
        generation: u64,
        group: String,
        member: String,
        preserve: bool,
    ) -> io::Result<()> {
        let permit = self
            .selections
            .clone()
            .try_acquire_owned()
            .map_err(|_| unavailable())?;
        self.request(|reply| {
            Command::Select(SelectionCommand {
                generation,
                group,
                member,
                preserve,
                reply,
                _permit: permit,
            })
        })
        .await
    }
    pub async fn begin_activation(&self, generation: &Arc<Generation>) -> io::Result<()> {
        self.request(|reply| Command::Begin(generation.catalog.selection.clone(), reply))
            .await
    }
    pub async fn publish(&self, generation: Arc<Generation>) -> io::Result<()> {
        self.request(|reply| Command::Publish(generation, reply))
            .await
    }
    pub async fn resume(&self) -> io::Result<()> {
        self.request(Command::Resume).await
    }

    pub async fn prepare(
        &self,
        validated: &mut ValidatedConfigs,
    ) -> io::Result<(u64, Vec<serde_json::Value>)> {
        self.check_config(validated)?;
        // Removing the last managed group still needs an empty publication to
        // retire the previous generation's automatic checks.
        let catalog = validated.catalog.get_or_insert_with(|| Catalog {
            nodes: Default::default(),
            selection: Default::default(),
        });
        self.request(|reply| Command::Prepare(catalog.selection.clone(), reply))
            .await?;
        let id = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let rules = super::rules::attach(
            validated,
            id,
            (!self.config.listeners.is_empty()).then(|| self.flows.clone()),
        )?;
        Ok((id, rules))
    }

    fn check_config(&self, validated: &ValidatedConfigs) -> io::Result<()> {
        if validated.control != self.config {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "controller listeners, credentials, origins, and cache_file_path require a restart",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
