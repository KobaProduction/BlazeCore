//! Shared FFI service lifecycle for Android and Apple platforms.

use std::borrow::Cow;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use blazecore_application::runtime_preparation as preparation;
use log::info;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::clock::RuntimeClock;
use crate::config::ResolvedConfig;
use crate::config::{Config, ConfigSource, MAX_CONFIG_FILE_BYTES, convert_cert_paths};

pub(super) mod live;
use crate::dns::DnsRegistry;
use crate::logging::{FILE_LOG_FLUSH_TIMEOUT, FileLogWriter, LogWriter};
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_server::start_servers_with_listeners;
use crate::tcp::tcp_server_handler_factory::ServerSecurity;
use crate::thread_util::WorkerCount;
#[cfg(unix)]
use crate::tun::run_tun_from_config_for_workers;

/// Global log file handle for file-based logging.
pub static LOG_FILE: OnceLock<parking_lot::Mutex<Option<Arc<FileLogWriter>>>> = OnceLock::new();
static LOG_FILE_SETUP: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
pub static LOGGER_SETUP: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Global flag to track if logger has been initialized.
pub static LOGGER_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Global state for the TUN service.
pub static TUN_SERVICE: OnceLock<parking_lot::Mutex<Option<TunServiceHandle>>> = OnceLock::new();

/// Global flag to track initialization.
#[cfg(not(target_os = "android"))]
pub static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SERVICE_LIFECYCLE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
static NEXT_SESSION: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(2);

thread_local! {
    #[cfg(target_os = "android")]
    static IN_CALLBACK: std::cell::Cell<bool> = std::cell::Cell::default();
    #[cfg(not(target_os = "android"))]
    static IN_CALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn in_callback() -> bool {
    IN_CALLBACK.get()
}

pub(super) fn with_callback<T>(call: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            IN_CALLBACK.set(self.0);
        }
    }
    let _reset = Reset(IN_CALLBACK.replace(true));
    call()
}

/// Handle to a running TUN service.
pub struct TunServiceHandle {
    pub id: std::ffi::c_long,
    pub(super) selection: Arc<super::selection::SessionSelection>,
    resources: Arc<crate::resources::ResourceScope>,
    network: crate::resources::NetworkRevision,
    /// Tokio runtime running the service.
    pub runtime: tokio::runtime::Runtime,
    /// Channel to signal shutdown.
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    /// Flag indicating if service is running.
    pub running: Arc<AtomicBool>,
    pub task: JoinHandle<std::io::Result<()>>,
    egress: EgressSockets,
    #[cfg(any(
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    pub packet_flow: Option<(std::ffi::c_long, crate::tun::PacketFlowInput)>,
}

pub(super) enum TunnelSource {
    ConfiguredFd,
    #[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
    AttachedFd(std::os::fd::OwnedFd),
    #[cfg(any(
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    PacketFlow(crate::tun::PacketFlowDevice),
}

impl TunnelSource {
    #[cfg(unix)]
    async fn run(
        self,
        config: crate::config::ResolvedTunConfig,
        shutdown: oneshot::Receiver<()>,
        resolver: Arc<dyn crate::resolver::Resolver>,
        transport: &ClientTransportFactory<'_>,
    ) -> std::io::Result<()> {
        match self {
            Self::ConfiguredFd => {
                run_tun_from_config_for_workers(config, shutdown, None, resolver, transport).await
            }
            #[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
            Self::AttachedFd(fd) => {
                crate::tun::run_mobile_tun_fd(config, fd, shutdown, resolver, transport).await
            }
            #[cfg(any(
                target_os = "ios",
                all(target_os = "macos", feature = "ffi"),
                all(test, unix, feature = "ffi")
            ))]
            Self::PacketFlow(device) => {
                use crate::tun::run_packet_flow_for_workers;
                run_packet_flow_for_workers(config, device, shutdown, resolver, transport).await
            }
        }
    }
}

#[cfg(unix)]
pub(super) struct ServiceStart {
    id: std::ffi::c_long,
    _lifecycle: parking_lot::MutexGuard<'static, ()>,
}

pub(super) fn check_config_size(size: usize) -> io::Result<()> {
    if size as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(config_too_large());
    }
    Ok(())
}

pub(super) fn config_too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "configuration string exceeds 8 MiB",
    )
}

mod service;

struct ServerTasks(Vec<JoinHandle<()>>);

impl ServerTasks {
    async fn stop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
        for task in self.0.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for ServerTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Set up log file for file-based logging.
///
/// Returns 0 on success, -1 on error.
pub fn setup_log_file(path_str: &str) -> i32 {
    let _setup = LOG_FILE_SETUP.lock();
    let file_mutex = LOG_FILE.get_or_init(|| parking_lot::Mutex::new(None));
    let writer = match FileLogWriter::new(path_str) {
        Ok(writer) => Arc::new(writer),
        Err(_) => return -1,
    };
    let previous = file_mutex.lock().clone();
    if let Some(previous) = previous {
        // Retain a stalled worker and refuse replacement rather than accumulating
        // uninterruptible threads across repeated set-log-file calls.
        if previous.shutdown_timeout(FILE_LOG_FLUSH_TIMEOUT).is_err() && !previous.is_finished() {
            return -1;
        }
    }
    *file_mutex.lock() = Some(writer);
    info!("Log file set to: {}", path_str);
    0
}

/// Write a log message to the log file if configured.
#[cfg(test)]
pub fn write_to_log_file(level: log::Level, target: &str, message: &str) {
    let writer = LOG_FILE.get().and_then(|slot| slot.lock().clone());
    if let Some(writer) = writer {
        writer.write_log(
            &log::Record::builder().level(level).target(target).build(),
            &format!("{} [{}] {}", level, target, message),
        );
    }
}

/// Flush the log file.
pub fn flush_log_file() {
    let writer = LOG_FILE.get().and_then(|slot| slot.lock().clone());
    if let Some(writer) = writer {
        writer.flush();
    }
}

/// Stop the TUN service and wait for shutdown.
///
/// This is the common shutdown logic used by both iOS and Android.
#[cfg(test)]
pub fn stop_service() -> bool {
    stop_service_if(|_| true)
}

pub(super) fn stop_service_if(should_stop: impl FnOnce(&TunServiceHandle) -> bool) -> bool {
    if !is_lifecycle_thread() {
        return false;
    }
    let _lifecycle = SERVICE_LIFECYCLE.lock();
    info!("Stopping TUN service");

    let Ok(handle) = take_service(should_stop) else {
        return false;
    };

    if let Some(handle) = handle {
        service::stop(handle);
    }

    info!("TUN service stop completed");
    // The process-global logger survives stop/start; reuse its single worker.
    flush_log_file();
    true
}

fn take_service(
    should_stop: impl FnOnce(&TunServiceHandle) -> bool,
) -> Result<Option<TunServiceHandle>, ()> {
    if let Some(service) = TUN_SERVICE.get() {
        let mut slot = service.lock();
        if slot.as_ref().is_some_and(|handle| !should_stop(handle)) {
            return Err(());
        }
        Ok(slot.take())
    } else {
        Ok(None)
    }
}

pub fn is_lifecycle_thread() -> bool {
    if in_callback() || tokio::runtime::Handle::try_current().is_ok() {
        log::error!("Synchronous service lifecycle calls require a thread outside Tokio");
        false
    } else {
        true
    }
}

/// Check if the TUN service is running.
pub fn is_service_running() -> bool {
    if let Some(service) = TUN_SERVICE.get() {
        let guard = service.lock();
        if let Some(ref handle) = *guard {
            return handle.running.load(Ordering::SeqCst);
        }
    }
    false
}

pub(super) fn notify_network_changed(handle: std::ffi::c_long) -> bool {
    if in_callback() {
        return false;
    }
    let Some(service) = TUN_SERVICE.get() else {
        return false;
    };
    let slot = service.lock();
    let Some(active) = slot
        .as_ref()
        .filter(|active| active.id == handle && active.running.load(Ordering::Acquire))
    else {
        return false;
    };
    active.network.embedded_path_changed();
    true
}

/// Start the service from a config YAML string.
///
/// This parses the config YAML and starts both TUN and any Server configs
/// (like mixed HTTP+SOCKS5 servers) that are defined in the config.
/// The config YAML must already have device_fd set in the TUN config.
#[cfg(test)]
pub async fn start_from_config(
    config_json: &str,
    shutdown: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    start_from_source(config_json, shutdown, TunnelSource::ConfiguredFd).await
}

#[cfg(test)]
async fn start_from_source(
    config_json: &str,
    shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
) -> std::io::Result<()> {
    let (_, work) = run_with_selection(
        config_json.into(),
        shutdown_rx,
        source,
        super::selection::SessionSelection::new(),
        EgressSockets::Standalone,
    )?;
    work.await
}

const MOBILE_WORKERS: WorkerCount = WorkerCount::new(2);

#[cfg(target_os = "android")]
pub(super) fn validate_android_config(config: String) -> io::Result<()> {
    if tokio::runtime::Handle::try_current().is_ok() || in_callback() {
        return Err(io::Error::other("cannot validate from runtime thread"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(prepare_config(Cow::Owned(config), false))
        .map(|_| ())
}

mod mobile;
#[cfg(target_os = "android")]
use mobile::prepare_config;
use mobile::{Security, run_with_security, validate_candidate, validate_mobile_tun};

struct MobileResources {
    routes: crate::routing::live::Table,
    security: ServerSecurity,
    resources: Arc<crate::resources::ResourceScope>,
    certificates: crate::certificates::Registry,
    dns: crate::dns::DnsRegistry,
    #[cfg(unix)]
    wireguard: crate::wireguard::Prepared,
    _reporter: crate::resources::ResourceReporter,
}

struct MobileRunning {
    ntp: Option<crate::ntp::Running>,
    servers: ServerTasks,
    snapshots: Option<crate::dns::DnsSnapshotTask>,
    #[cfg(unix)]
    wireguard: crate::wireguard::Running,
}

fn startup_cancelled(failure: &blazecore_domain::runtime::Failure<std::io::Error>) -> bool {
    failure.step == blazecore_domain::runtime::Step::StartClock
        && failure.error.kind() == std::io::ErrorKind::Interrupted
}

#[cfg(test)]
#[test]
fn interrupted_worker_failure_is_not_clock_cancellation() {
    use blazecore_domain::runtime::{Failure, Step};
    for step in [Step::StartWireguard, Step::StartListeners] {
        let failure = Failure {
            step,
            error: std::io::Error::from(std::io::ErrorKind::Interrupted),
            cleanup: Vec::new(),
        };
        assert!(!startup_cancelled(&failure));
    }
    let failure = Failure {
        step: Step::StartClock,
        error: std::io::Error::from(std::io::ErrorKind::Interrupted),
        cleanup: Vec::new(),
    };
    assert!(startup_cancelled(&failure));
}

/// One owner per embedded runtime. All concurrent measurements on that
/// runtime share its admission limits and network revision.
pub(super) fn mobile_resources() -> io::Result<Arc<crate::resources::ResourceScope>> {
    crate::resources::ResourceScope::new(crate::config::GlobalLimits::default())
}

type MobileWork<'a> = futures::future::BoxFuture<'a, io::Result<()>>;

fn run_with_selection<'a>(
    config_json: Cow<'a, str>,
    shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
    selection: Arc<super::selection::SessionSelection>,
    egress: EgressSockets,
) -> io::Result<(Arc<crate::resources::ResourceScope>, MobileWork<'a>)> {
    let resources = mobile_resources()?;
    let runtime_scope = resources.clone();
    let work = Box::pin(async move {
        run_with_security(
            config_json,
            shutdown_rx,
            source,
            selection,
            Security {
                security: ServerSecurity::new(Arc::new(RuntimeClock::default())),
                runtime_scope,
                egress,
            },
        )
        .await
    });
    Ok((resources, work))
}

#[cfg(all(test, unix))]
#[path = "certificate_tests.rs"]
mod certificate_tests;

#[cfg(all(test, unix, feature = "wireguard"))]
#[path = "wireguard_tests.rs"]
mod wireguard_tests;

#[cfg(all(test, unix))]
#[path = "rule_source_tests.rs"]
mod rule_source_tests;

#[cfg(all(test, unix))]
#[path = "ntp_tests.rs"]
mod ntp_tests;

#[cfg(all(test, unix))]
mod attached;
#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, unix))]
#[tokio::test]
async fn attached_mobile_fd_owns_its_duplicate_until_service_stops() {
    attached::exercise().await;
}
