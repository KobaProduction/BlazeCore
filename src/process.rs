use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::runtime_preparation as preparation;
use notify::RecommendedWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::address::NetLocation;
use crate::config::ResolvedConfig;
use crate::config::{self, BindLocation, Config, ValidatedConfigs};
use crate::dns::{self, DnsRegistry};
use crate::option_util::OneOrSome;
use crate::resources;
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_server::TcpListeners;
use crate::thread_util::WorkerCount;
use crate::xhttp::browser::Dialer;

pub(crate) mod reload_requests;
mod supervisor;

#[cfg(unix)]
use crate::rule_updater::CacheLease;
#[cfg(not(unix))]
type CacheLease = std::fs::File;

const RELOAD_DEBOUNCE: Duration = Duration::from_secs(5);

mod activation;
mod candidate;
mod replacement;
mod running;
mod setup;
mod watch;
mod workers;
use candidate::{CandidateServices, load_candidate};
use setup::prepare_tracking;
type DiscoverDependencies<'a> = dyn FnMut(&[PathBuf], &[PathBuf], Option<&Path>) + Send + 'a;

async fn validate_configs(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    workers: WorkerCount,
    browser: &Dialer,
) -> io::Result<ValidatedConfigs> {
    let resources = resources::ResourceScope::new(config::GlobalLimits::default())?;
    candidate::validate(paths, configs, discovered, workers, browser, &resources).await
}

#[cfg(unix)]
type GenerationTunFds = std::collections::HashMap<std::os::fd::RawFd, Arc<std::os::fd::OwnedFd>>;

struct PreparedServers {
    accepted_configs: Vec<Config>,
    browser: Dialer,
    egress: EgressSockets,
    security: crate::tcp::tcp_server_handler_factory::ServerSecurity,
    resources: std::sync::Arc<resources::ResourceScope>,
    workers: WorkerCount,
    services: GenerationResources,
    generation: Option<std::sync::Arc<crate::control::runtime::Generation>>,
    config_source: Option<Arc<config::ConfigSource>>,
    file_source: Option<Arc<config::ConfigSource>>,
    certificates: crate::certificates::Registry,
    validated: ValidatedConfigs,
    dns: DnsRegistry,
    tcp: TcpListeners,
    #[cfg(any(unix, windows))]
    wireguard: crate::wireguard::Prepared,
}
struct GenerationResources {
    ntp: crate::ntp::Prepared,
    #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
    capture: Option<crate::desktop::CaptureAttachment>,
    cache_lease: Option<std::sync::Arc<CacheLease>>,
    #[cfg(unix)]
    remote_rules: crate::rule_updater::Refresh,
    #[cfg(unix)]
    tun_fds: GenerationTunFds,
}

#[cfg(test)]
async fn prepare(
    paths: &[String],
    previous: Option<&PreparedServers>,
) -> io::Result<PreparedServers> {
    let resources = previous
        .map(|s| s.resources.clone())
        .unwrap_or_else(|| resources::test_support::new_scope(config::GlobalLimits::default()));
    let security = previous.map_or_else(default_security, |previous| previous.security.clone());
    // Keep candidate preparation out of the enclosing reload test's future.
    Box::pin(setup::prepare_with_scope(
        paths, previous, &resources, &security,
    ))
    .await
}

fn default_security() -> crate::tcp::tcp_server_handler_factory::ServerSecurity {
    crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::new(
        crate::clock::RuntimeClock::default(),
    ))
}

struct PreparationServices<'a> {
    previous_servers: Option<&'a PreparedServers>,
    browser: &'a Dialer,
    egress: &'a EgressSockets,
    security: &'a crate::tcp::tcp_server_handler_factory::ServerSecurity,
    network: &'a crate::desktop::NetworkSession,
    resources: &'a std::sync::Arc<resources::ResourceScope>,
    workers: WorkerCount,
}

#[derive(Default)]
pub(crate) struct InheritedTunFds {
    #[cfg(unix)]
    declared: std::collections::HashMap<std::os::fd::RawFd, Option<Arc<std::os::fd::OwnedFd>>>,
}

#[cfg(unix)]
impl InheritedTunFds {
    pub(crate) fn insert(&mut self, fd: std::os::fd::RawFd, owned: std::os::fd::OwnedFd) {
        self.declared.insert(fd, Some(Arc::new(owned)));
    }

    fn worker_fd(
        &self,
        tun_fds: &mut GenerationTunFds,
        fd: std::os::fd::RawFd,
    ) -> io::Result<Option<std::os::fd::OwnedFd>> {
        if let Some(existing) = tun_fds.get(&fd) {
            return existing.try_clone().map(Some);
        }
        let Some(declared) = self.declared.get(&fd) else {
            return Ok(None);
        };
        let original = declared.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("inherited TUN descriptor {fd} was released"),
            )
        })?;
        let worker = original.try_clone()?;
        tun_fds.insert(fd, Arc::clone(original));
        Ok(Some(worker))
    }

    fn commit(&mut self, prepared: &PreparedServers) {
        // The active generation now owns each used descriptor. Keep the number
        // reserved so a later configuration cannot attach to a recycled slot.
        for fd in prepared.services.tun_fds.keys() {
            self.declared.insert(*fd, None);
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn has_native_wireguard(prepared: &PreparedServers) -> bool {
    #[cfg(target_os = "linux")]
    let active = prepared.validated.linux_wireguard.is_some();
    #[cfg(windows)]
    let active = prepared.validated.windows_wireguard.is_some();
    active
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Default, PartialEq)]
enum NativeReadiness {
    #[default]
    Unchecked,
    Verified(resources::NetworkCheckpoint),
    Failed,
}

#[cfg(any(target_os = "linux", windows))]
impl NativeReadiness {
    fn commit(
        &mut self,
        revision: &resources::NetworkRevision,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let Self::Verified(checkpoint) = std::mem::replace(self, Self::Failed) else {
            return Err(io::Error::other(
                "native WireGuard readiness has no verified scope",
            ));
        };
        let result = revision.if_current(checkpoint, publish).map_err(|_| {
            io::Error::new(
                io::ErrorKind::Interrupted,
                "native WireGuard scope changed before publishing readiness",
            )
        })?;
        // A controller-only failure can still restore after another live scope check.
        *self = Self::Unchecked;
        result
    }
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
struct PreparedUpdate {
    generation: u64,
    routes: Option<crate::routing::live::Pending>,
    keep_listeners: bool,
    clients: crate::wireguard::Running,
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
impl PreparedUpdate {
    /// The restoration path also commits readiness. It must reopen the old
    /// listener gate without installing the failed candidate's policy.
    fn publish(
        &mut self,
        prepared: &PreparedServers,
        active: &mut crate::wireguard::Running,
        table: &crate::routing::live::Table,
    ) {
        if prepared.generation.as_ref().map(|g| g.id) == Some(self.generation)
            && let Some(routes) = self.routes.take()
        {
            let staged = std::mem::take(&mut self.clients);
            self.clients = prepared.wireguard.commit_clients(active, staged);
            table.publish(routes);
        }
        prepared.tcp.activate();
    }
}

#[derive(Default)]
struct RunningServers {
    #[cfg(unix)]
    inherited_tun_fds: InheritedTunFds,
    ntp: Option<crate::ntp::Running>,
    listeners: Vec<JoinHandle<()>>,
    #[cfg(any(unix, windows))]
    tun: Vec<crate::tun::TunTask>,
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    routes: crate::routing::live::Table,
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pending_update: Option<PreparedUpdate>,
    reporter: Option<resources::ResourceReporter>,
    dns_snapshots: Option<dns::DnsSnapshotTask>,
    quic_retirements: crate::listener_tasks::QuicRetirements,
    #[cfg(any(unix, windows))]
    wireguard: crate::wireguard::Running,
    #[cfg(any(target_os = "linux", windows))]
    native_readiness: NativeReadiness,
}

struct CancellableReplacement<'a, 'b> {
    effects: ReloadEffects<'a>,
    shutdown: &'b mut ShutdownSignals,
}

#[derive(Default)]
struct ReloadEffects<'a> {
    control: Option<&'a crate::control::runtime::ControlService>,
    recovery_epoch: Option<u64>,
    #[cfg(any(target_os = "linux", windows))]
    network: Option<&'a mut crate::desktop::NetworkSession>,
}

struct ActivationEffects<'a> {
    control: Option<&'a crate::control::runtime::ControlService>,
    api: Option<&'a mut Option<crate::clash_api::ApiService>>,
    api_reload: Option<&'a tokio::sync::mpsc::Sender<reload_requests::Request>>,
    network: Option<&'a mut crate::desktop::NetworkSession>,
}

struct WorkerEffects;
impl Drop for RunningServers {
    fn drop(&mut self) {
        for task in &self.listeners {
            task.abort();
        }
    }
}

struct ConfigEditWatch {
    watcher: RecommendedWatcher,
    events: mpsc::Receiver<()>,
    filter: crate::file_watcher::EventFilter,
}

struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    events: crate::file_watcher::EventFilter,
    recovery_events: crate::file_watcher::EventFilter,
    tx: mpsc::Sender<()>,
    recovery_tx: mpsc::Sender<()>,
    recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

#[cfg(windows)]
struct ShutdownSignals(tokio::signal::windows::CtrlC);

#[cfg(windows)]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        tokio::signal::windows::ctrl_c().map(Self)
    }
    async fn recv(&mut self) {
        self.0.recv().await;
    }
}

struct ReloadSignal {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            self.signal.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }
}

pub(crate) struct RunPolicy {
    pub(crate) dry_run: bool,
    pub(crate) no_reload: bool,
}
#[cfg(all(test, target_os = "linux"))]
pub(crate) async fn run(
    paths: Vec<String>,
    policy: RunPolicy,
    workers: WorkerCount,
    browser: Dialer,
) -> io::Result<()> {
    run_with_inherited_tun(paths, policy, workers, browser, InheritedTunFds::default()).await
}

pub(crate) async fn run_with_inherited_tun(
    paths: Vec<String>,
    policy: RunPolicy,
    workers: WorkerCount,
    browser: Dialer,
    inherited_tun_fds: InheritedTunFds,
) -> io::Result<()> {
    if policy.dry_run {
        let configs = config::load_config_candidate(&paths, true).await?.configs;
        let validated =
            validate_configs(&paths, configs, &mut |_, _, _| {}, workers, &browser).await?;
        validated.log_data_plane_plan();
        println!("Configuration valid");
        return Ok(());
    }
    let options = supervisor::RunOptions {
        paths,
        no_reload: policy.no_reload,
        workers,
        browser,
        inherited_tun_fds,
    };
    run_supervisor(options).await
}
async fn run_supervisor(options: supervisor::RunOptions) -> io::Result<()> {
    let started = std::time::Instant::now();
    supervisor::start(&options);
    let mut network = crate::desktop::NetworkSession::default();
    let mut control = None;
    let mut api = None;
    let result = serve(options, &mut control, &mut api, &mut network).await;
    let result = supervisor::finish(result, network.close().await, started.elapsed());
    supervisor::allow_log_delivery(control.as_ref()).await;
    stop_control(api, control).await;
    result
}

async fn serve(
    options: supervisor::RunOptions,
    control: &mut Option<crate::control::runtime::ControlService>,
    api: &mut Option<crate::clash_api::ApiService>,
    network: &mut crate::desktop::NetworkSession,
) -> io::Result<()> {
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    supervisor::run(options, control, api, network, &mut shutdown, &mut reload).await
}

async fn stop_control(
    mut api: Option<crate::clash_api::ApiService>,
    mut control: Option<crate::control::runtime::ControlService>,
) {
    if let Some(api) = &mut api {
        api.shutdown().await;
    }
    drop(api);
    if let Some(control) = &mut control {
        control.shutdown().await;
    }
    drop(control);
}

fn finish_process(result: io::Result<()>, cleanup: io::Result<()>) -> io::Result<()> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (result, Err(error)) => Err(io::Error::other(format!(
            "managed TUN cleanup failed: {error}; process: {result:?}"
        ))),
    }
}

async fn wait_with_reconciliation<T>(
    change: impl std::future::Future<Output = T>,
    network: &mut crate::desktop::NetworkSession,
) -> io::Result<T> {
    tokio::pin!(change);
    loop {
        tokio::select! {
            biased;
            _result = &mut change => return Ok(_result),
            _ = network.changed() => {
                // Retain in-flight refreshes and finish network mutations before handling reload/shutdown.
                network.reconcile().await?;
            }
        }
    }
}

async fn remote_rule_change(prepared: &mut PreparedServers) {
    #[cfg(unix)]
    prepared
        .services
        .remote_rules
        .changed(&prepared.dns, prepared.validated.global_limits)
        .await;
    #[cfg(not(unix))]
    {
        let _ = prepared;
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[path = "../tests/cases/retention/process.rs"]
mod retention_tests;

#[cfg(test)]
mod tests;
