use crate::atomic::AtomicU64;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use parking_lot::RwLock;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use super::catalog::Catalog;
use super::flows::FlowRegistry;
use super::selection::{SelectionOwner, SelectionView};
use crate::config::{ControlConfig, ValidatedConfigs};

pub struct Generation {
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

async fn stop_automatic(task: Option<AbortOnDropHandle<()>>) {
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
}

async fn begin_owner_activation(
    owner: &mut SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    view: &SelectionView,
    paused: &mut bool,
    automatic: &mut Option<AbortOnDropHandle<()>>,
) -> io::Result<()> {
    owner.reconcile(view)?;
    *paused = true;
    if let Some(runtime) = runtime.upgrade() {
        let mut active = runtime.active.write();
        active.ready = false;
        runtime.activating.store(true, Ordering::Release);
        runtime.cancel_probes();
    }
    stop_automatic(automatic.take()).await;
    Ok(())
}

fn restart_automatic(runtime: &Weak<ControlRuntime>) -> Option<AbortOnDropHandle<()>> {
    let runtime = runtime.upgrade()?;
    let generation = runtime.generation();
    runtime.activating.store(false, Ordering::Release);
    let generation = generation.ok()?;
    if generation.catalog.selection.automatic.0.is_empty() {
        return None;
    }
    Some(AbortOnDropHandle::new(tokio::spawn(
        super::probes::run_automatic(Arc::downgrade(&runtime), generation, runtime.probe_epoch()),
    )))
}

fn publish_generation(
    owner: &mut SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    generation: Arc<Generation>,
    reply: Reply,
) {
    let result = owner.activate(generation.catalog.selection.clone());
    if result.is_ok()
        && let Some(runtime) = runtime.upgrade()
    {
        let mut active = runtime.active.write();
        runtime.cancel_probes();
        *active = ActiveGeneration {
            generation: Some(generation),
            ready: false,
        };
    }
    let _ = reply.send(result);
}

async fn select_member(
    mut owner: SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    selection: SelectionCommand,
) -> Option<SelectionOwner> {
    if !current_generation(runtime, selection.generation) {
        let error = io::Error::new(
            io::ErrorKind::WouldBlock,
            "generation changed; refetch before selecting",
        );
        let _ = selection.reply.send(Err(error));
        return Some(owner);
    }
    let (group, member) = (selection.group, selection.member);
    let preserve = selection.preserve;
    // File sync must not block a Tokio worker or the forwarding tasks on it.
    let (owner, result) = tokio::task::spawn_blocking(move || {
        let result = owner.select_with_policy(&group, &member, preserve);
        (owner, result)
    })
    .await
    .ok()?;
    let _ = selection.reply.send(result);
    Some(owner)
}
fn current_generation(runtime: &Weak<ControlRuntime>, generation: u64) -> bool {
    runtime.upgrade().is_some_and(|runtime| {
        runtime
            .generation()
            .is_ok_and(|active| active.id == generation)
    })
}

async fn await_owner_command(
    receiver: &mut mpsc::Receiver<Command>,
    automatic: &mut Option<AbortOnDropHandle<()>>,
    shutdown: &CancellationToken,
) -> Option<Command> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return None,
            _command = receiver.recv() => return _command,
            _result = async { automatic.as_mut().unwrap().await }, if automatic.is_some() => {
                *automatic = None;
                if let Err(error) = _result {
                    log::error!("Automatic group probe supervisor stopped: {error}");
                }
            }
        }
        if shutdown.is_cancelled() {
            return None;
        }
    }
}

async fn run_owner(
    mut owner: SelectionOwner,
    mut receiver: mpsc::Receiver<Command>,
    runtime: Weak<ControlRuntime>,
    shutdown: CancellationToken,
) {
    let mut queue = OwnerQueue::default();
    while !shutdown.is_cancelled() {
        let Some(command) = queue.next(&runtime, &mut receiver, &shutdown).await else {
            break;
        };
        let Some(next) = queue.dispatch(owner, &runtime, command).await else {
            break;
        };
        owner = next;
    }
    stop_automatic(queue.automatic).await;
}
#[derive(Default)]
struct OwnerQueue {
    paused: bool,
    pending: VecDeque<SelectionCommand>,
    automatic: Option<AbortOnDropHandle<()>>,
}
impl OwnerQueue {
    async fn next(
        &mut self,
        runtime: &Weak<ControlRuntime>,
        receiver: &mut mpsc::Receiver<Command>,
        shutdown: &CancellationToken,
    ) -> Option<Command> {
        if !self.paused
            && let Some(mut selection) = self.pending.pop_front()
        {
            selection.generation = runtime
                .upgrade()
                .and_then(|runtime| runtime.generation().ok())
                .map(|generation| generation.id)
                .unwrap_or(0);
            Some(Command::Select(selection))
        } else {
            await_owner_command(receiver, &mut self.automatic, shutdown).await
        }
    }
    async fn dispatch(
        &mut self,
        mut owner: SelectionOwner,
        runtime: &Weak<ControlRuntime>,
        command: Command,
    ) -> Option<SelectionOwner> {
        match command {
            Command::Prepare(view, reply) => {
                let _ = reply.send(owner.reconcile(&view));
            }
            Command::Begin(view, reply) => self.begin(&mut owner, runtime, &view, reply).await,
            Command::Publish(generation, reply) => {
                publish_generation(&mut owner, runtime, generation, reply)
            }
            Command::Resume(reply) => self.resume(runtime, reply).await,
            Command::Select(selection) if self.paused => self.pending.push_back(selection),
            Command::Select(selection) => return select_member(owner, runtime, selection).await,
        }
        Some(owner)
    }
    async fn begin(
        &mut self,
        owner: &mut SelectionOwner,
        runtime: &Weak<ControlRuntime>,
        view: &SelectionView,
        reply: Reply,
    ) {
        let result =
            begin_owner_activation(owner, runtime, view, &mut self.paused, &mut self.automatic)
                .await;
        let _ = reply.send(result);
    }
    async fn resume(&mut self, runtime: &Weak<ControlRuntime>, reply: Reply) {
        self.paused = false;
        stop_automatic(self.automatic.take()).await;
        self.automatic = restart_automatic(runtime);
        let _ = reply.send(Ok(()));
    }
}

#[cfg(test)]
mod tests;
