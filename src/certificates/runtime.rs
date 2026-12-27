use std::fs::File;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::{ChallengeConfig, Input, Source, Spec, acme, challenge, visit_resolved};
use crate::config::{BindLocation, ResolvedConfig, Transport, ValidatedConfigs};
use crate::dns::RuntimeDns;
use crate::tcp::chain_builder::ClientTransportFactory;

mod preparation;
pub(crate) struct Registry {
    runtime: Arc<RuntimeDns>,
    workers: Vec<Arc<Worker>>,
    replacements: Mutex<Vec<Arc<Worker>>>,
}

struct Worker {
    source: Arc<Source>,
    lock: Option<Arc<File>>,
    listeners: Mutex<Vec<Arc<TcpListener>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Worker {
    fn matches_source(&self, source: &Source) -> bool {
        // Implicit file-source names depend on discovery order, not identity.
        self.source.spec == source.spec
            && self.source.trust_digest == source.trust_digest
            && (self.source.name == source.name
                || (self.source.name.starts_with('@') && source.name.starts_with('@')))
    }

    async fn stop_task(&self) {
        let task = self.task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().take() {
            task.abort();
        }
    }
}

impl Registry {
    #[cfg(test)]
    pub(crate) async fn prepare(
        validated: &mut ValidatedConfigs,
        previous: Option<&Self>,
    ) -> io::Result<Self> {
        Self::prepare_with_retiring(validated, previous, &[]).await
    }

    #[cfg(test)]
    pub(crate) async fn prepare_with_retiring(
        validated: &mut ValidatedConfigs,
        previous: Option<&Self>,
        retiring: &[ResolvedConfig],
    ) -> io::Result<Self> {
        let runtime = previous.map_or_else(acme::test_runtime, |registry| registry.runtime.clone());
        Self::prepare_with_runtime(validated, previous, retiring, runtime).await
    }

    pub(crate) async fn prepare_with_retiring_at(
        validated: &mut ValidatedConfigs,
        previous: Option<&Self>,
        retiring: &[ResolvedConfig],
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        let runtime = previous.map_or_else(
            || RuntimeDns::new(factory),
            |registry| registry.runtime.clone(),
        );
        Self::prepare_with_runtime(validated, previous, retiring, runtime).await
    }

    async fn prepare_with_runtime(
        validated: &mut ValidatedConfigs,
        previous: Option<&Self>,
        retiring: &[ResolvedConfig],
        runtime: Arc<RuntimeDns>,
    ) -> io::Result<Self> {
        preparation::Preparation::new(previous, retiring, runtime).prepare(validated)
    }

    /// Finish binds deferred for ports still owned by the retiring proxy generation.
    pub(crate) async fn bind_pending(&self) -> io::Result<()> {
        for worker in &self.workers {
            let Spec::Acme(config) = &worker.source.spec else {
                continue;
            };
            let ChallengeConfig::Http01 { listen } = &config.challenge else {
                continue;
            };
            for address in listen {
                self.bind_worker(worker, *address)?;
            }
        }
        Ok(())
    }

    fn bind_worker(&self, worker: &Worker, address: std::net::SocketAddr) -> io::Result<()> {
        let bound = worker
            .listeners
            .lock()
            .iter()
            .any(|listener| listener.local_addr().ok().as_ref() == Some(&address));
        if !bound {
            let listener = self
                .runtime
                .egress()
                .tcp_listener(address, 1024, None)
                .map_err(|error| http_bind_error(&worker.source, address, error))?;
            worker.listeners.lock().push(Arc::new(listener));
        }
        Ok(())
    }
    pub(crate) fn listener_addresses(&self) -> Vec<std::net::SocketAddr> {
        let mut addresses = Vec::new();
        for worker in &self.workers {
            addresses.extend(
                worker
                    .listeners
                    .lock()
                    .iter()
                    .filter_map(|listener| listener.local_addr().ok()),
            );
        }
        addresses
    }

    pub(crate) async fn start(&self) {
        let replacements = std::mem::take(&mut *self.replacements.lock());
        for worker in replacements {
            worker.stop_task().await;
        }
        for worker in &self.workers {
            self.start_worker(worker);
        }
    }
    fn start_worker(&self, worker: &Worker) {
        let mut task = worker.task.lock();
        if task.is_some() {
            return;
        }
        let source = worker.source.clone();
        let listeners = worker.listeners.lock().clone();
        refresh_cached(&source);
        // Keep the storage lease until the aborted task has actually finished.
        let lock = worker.lock.clone();
        let runtime = self.runtime.clone();
        *task = Some(tokio::spawn(serve_worker(source, listeners, runtime, lock)));
    }

    pub(crate) async fn shutdown(&mut self) {
        for worker in self.workers.drain(..) {
            if Arc::strong_count(&worker) == 1 {
                worker.stop_task().await;
            }
        }
    }

    pub(crate) async fn retire_unused(&self, next: &Self) {
        for worker in &self.workers {
            if !next
                .workers
                .iter()
                .any(|retained| Arc::ptr_eq(worker, retained))
            {
                worker.stop_task().await;
                worker.listeners.lock().clear();
            }
        }
    }

    pub(crate) async fn stop(&self) {
        for worker in &self.workers {
            worker.stop_task().await;
            worker.listeners.lock().clear();
        }
    }
}

fn refresh_cached(source: &Source) {
    if let Spec::Acme(config) = &source.spec
        && let Err(error) = acme::load_cached(source, config)
    {
        log::error!(
            "Certificate source {} could not refresh durable state during activation: {}; retaining prepared certificate",
            source.name,
            acme::state_error(config, error)
        );
    }
}
async fn serve_worker(
    source: Arc<Source>,
    listeners: Vec<Arc<TcpListener>>,
    runtime: Arc<RuntimeDns>,
    _lock: Option<Arc<File>>,
) {
    match &source.spec {
        Spec::Files { .. } => watch_files(&source).await,
        Spec::Acme(config) => {
            tokio::select! {
                _ = acme::run(source.clone(), config, runtime) => {}
                _result = challenge::serve(listeners, source.clone()) => {
                    if _result.is_err() {
                        log::error!("Certificate source {} HTTP-01 listener failed", source.name);
                    }
                }
            }
        }
    }
}
fn http_bind_error(source: &Source, address: std::net::SocketAddr, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "certificate source {} HTTP-01 bind at {address}: {error}",
            source.name
        ),
    )
}

fn retiring_proxy_covers(configs: &[ResolvedConfig], address: std::net::SocketAddr) -> bool {
    configs.iter().any(|config| {
        let ResolvedConfig::Server(server) = config else {
            return false;
        };
        if server.transport != Transport::Tcp {
            return false;
        }
        let BindLocation::Address(addresses) = &server.bind_location else {
            return false;
        };
        addresses
            .iter()
            .filter_map(|bound| bound.literal_socket_addr())
            .any(|bound| covers(bound, address))
    })
}

fn covers(bound: std::net::SocketAddr, address: std::net::SocketAddr) -> bool {
    // Do not infer ownership across address families or by widening a binding.
    bound == address
        || (bound.port() == address.port()
            && bound.is_ipv4() == address.is_ipv4()
            && bound.ip().is_unspecified())
}
const DEBOUNCE: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(1);
const RECONCILE: Duration = Duration::from_secs(60);
async fn watch_files(source: &Source) {
    let Spec::Files { cert, key } = &source.spec else {
        return;
    };
    let paths: Vec<_> = [cert, key]
        .into_iter()
        .filter_map(|input| match input {
            Input::File(path) => Some(path),
            Input::Inline(_) => None,
        })
        .collect();
    watch_paths(source, &paths).await;
}
async fn watch_paths(source: &Source, paths: &[&std::path::PathBuf]) {
    let (tx, mut changes) = tokio::sync::mpsc::channel(1);
    let mut watcher = None;
    let mut refresh_watch = true;
    let mut watch_error = None;
    let mut next_warning = tokio::time::Instant::now();
    loop {
        if refresh_watch {
            watch_error = replace_watch(paths, tx.clone(), &mut watcher).err();
        }
        let result = source.refresh_files();
        report_file_refresh(source, watch_error.as_ref(), &result, &mut next_warning);
        refresh_watch = wait_for_change(&mut changes, watch_error.is_some(), result).await;
    }
}
fn replace_watch(
    paths: &[&std::path::PathBuf],
    tx: tokio::sync::mpsc::Sender<()>,
    watcher: &mut Option<notify::RecommendedWatcher>,
) -> io::Result<()> {
    // Build replacement watches before dropping the old ones, including symlink targets.
    *watcher = Some(crate::file_watcher::watch(paths, tx)?);
    Ok(())
}
async fn wait_for_change(
    changes: &mut tokio::sync::mpsc::Receiver<()>,
    watch_error: bool,
    result: io::Result<bool>,
) -> bool {
    // Retry separate writes promptly; reconcile missed events and watch failures periodically.
    let delay = if result.is_err() { RETRY } else { RECONCILE };
    tokio::select! {
                _ = changes.recv() => {
    crate::file_watcher::debounce(changes,DEBOUNCE).await;
    true
    }
    _=tokio::time::sleep(delay)=>watch_error||matches!(result,Ok(true))
    }
}

fn report_file_refresh(
    source: &Source,
    watch_error: Option<&io::Error>,
    result: &io::Result<bool>,
    next_warning: &mut tokio::time::Instant,
) {
    if matches!(result, Ok(true)) {
        log::info!("Certificate source {} rotated", source.name);
    }
    if (watch_error.is_some() || result.is_err()) && tokio::time::Instant::now() >= *next_warning {
        if let Some(error) = watch_error {
            log::error!(
                "Certificate source {} watch failed: {error}; using reconciliation",
                source.name
            );
        }
        if let Err(error) = result {
            log::error!(
                "Certificate source {} update failed: {error}; retrying and retaining last good pair (expired certificates are not served)",
                source.name
            );
        }
        *next_warning = tokio::time::Instant::now() + RECONCILE;
    }
}

#[cfg(test)]
mod tests;
