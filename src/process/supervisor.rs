//! Process startup and configuration reload orchestration.

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
};

use blazecore_application::desktop_initial;
use tokio::sync::mpsc;

use crate::thread_util::WorkerCount;
use crate::{
    clash_api::ApiService, config, control::runtime::ControlService, desktop::NetworkSession,
    tcp::tcp_server::TcpListeners,
};

use super::reload_requests::{Mode, Operation, Outcome as ApiReloadOutcome, Request as ApiReload};

mod activation;
mod candidate;
mod initial;
mod transactions;
mod wait;
use super::{
    ConfigWatches, PreparedServers, ReloadSignal, RunningServers, ShutdownSignals,
    prepare_tracking, remote_rule_change, wait_with_reconciliation,
};
#[cfg(all(unix, test))]
use candidate::read_reload_input;
use candidate::stage_reload;

pub(super) struct RunOptions {
    pub(super) paths: Vec<String>,
    pub(super) no_reload: bool,
    pub(super) workers: WorkerCount,
    pub(super) browser: super::Dialer,
    pub(super) inherited_tun_fds: super::InheritedTunFds,
}

mod host;

pub(super) async fn run(
    options: RunOptions,
    control: &mut Option<ControlService>,
    api: &mut Option<ApiService>,
    network: &mut NetworkSession,
    shutdown: &mut ShutdownSignals,
    reload: &mut ReloadSignal,
) -> io::Result<()> {
    let resources = crate::resources::ResourceScope::new(config::GlobalLimits::default())?;
    crate::resources::designate_snapshot(&resources);
    let host = host::Host {
        control,
        api,
        network,
        shutdown,
        reload,
    };
    let started = std::time::Instant::now();
    log::info!("runtime.start preparing listeners and network resources");
    let result = host.serve(options, resources).await;
    report_exit(&result, started.elapsed());
    result
}

fn report_exit(result: &io::Result<()>, elapsed: std::time::Duration) {
    let ms = elapsed.as_millis();
    match result {
        Ok(()) => log::info!("runtime.stopped uptime_ms={ms}"),
        Err(error) => log::error!(target: "blazecore::critical",
            "runtime.failed uptime_ms={ms} error_kind={:?}", error.kind()),
    }
}

impl Supervisor<'_> {
    async fn run(&mut self, inherited_tun_fds: super::InheritedTunFds) -> io::Result<()> {
        let Some(mut prepared) = self.prepare_initial().await? else {
            return Ok(());
        };
        #[cfg(not(unix))]
        let _ = inherited_tun_fds;
        let mut running = RunningServers::default();
        #[cfg(unix)]
        running.use_inherited_tun_fds(inherited_tun_fds);
        if !self.start_initial(&mut running, &mut prepared).await? {
            return Ok(());
        }
        self.supervise(&mut running, &mut prepared).await
    }
}

struct Supervisor<'a> {
    paths: Vec<String>,
    watches: ConfigWatches,
    changes: mpsc::Receiver<()>,
    control: &'a mut Option<ControlService>,
    api: &'a mut Option<ApiService>,
    network: &'a mut NetworkSession,
    shutdown: &'a mut ShutdownSignals,
    reload: &'a mut ReloadSignal,
    api_reload: mpsc::Sender<ApiReload>,
    api_requests: mpsc::Receiver<ApiReload>,
    recovery: Recovery,
    resources: std::sync::Arc<crate::resources::ResourceScope>,
    egress: super::EgressSockets,
    security: crate::tcp::tcp_server_handler_factory::ServerSecurity,
    workers: WorkerCount,
    browser: super::Dialer,
}

enum WaitOutcome<T> {
    Shutdown,
    TunFailure(io::Error),
    Ready(T),
}

enum ReloadTrigger {
    Signal,
    Watch,
    Api(ApiReload),
    NetworkRecovery(u64),
}

#[derive(Default)]
struct Recovery {
    completed: u64,
    retry_at: Option<tokio::time::Instant>,
}

impl Recovery {
    async fn pending(&self, events: Option<tokio::sync::watch::Receiver<(bool, u64)>>) -> u64 {
        let Some(mut events) = events else {
            return std::future::pending().await;
        };
        if let Some(retry_at) = self.retry_at {
            tokio::time::sleep_until(retry_at).await;
        }
        let epoch = events
            .wait_for(|&(online, epoch)| online && epoch != self.completed)
            .await
            .ok()
            .map(|current| current.1);
        match epoch {
            Some(epoch) => epoch,
            None => std::future::pending().await,
        }
    }

    fn attempting(&mut self, trigger: &ReloadTrigger) {
        if matches!(trigger, ReloadTrigger::NetworkRecovery(_)) {
            self.retry_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(2));
        }
    }

    fn complete(&mut self, trigger: &ReloadTrigger) {
        if let ReloadTrigger::NetworkRecovery(epoch) = *trigger {
            self.completed = epoch;
            self.retry_at = None;
        }
    }
}

impl ReloadTrigger {
    fn recovery_epoch(&self) -> Option<u64> {
        match *self {
            Self::NetworkRecovery(epoch) => Some(epoch),
            _ => None,
        }
    }

    fn notify(self, outcome: ApiReloadOutcome) {
        if let Self::Api(request) = self {
            let _ = request.reply.send(outcome);
        }
    }

    fn take_input(&mut self) -> ReloadInput {
        match self {
            Self::Api(_) => ReloadInput::Files { keep_edits: false },
            Self::NetworkRecovery(_) => ReloadInput::NetworkRecovery,
            _ => ReloadInput::Files { keep_edits: true },
        }
    }

    fn should_apply(&self, generation: Option<u64>) -> bool {
        match self {
            Self::Api(request) => {
                !request.reply.is_closed() && Some(request.expected_generation) == generation
            }
            _ => true,
        }
    }
}

enum ReloadInput {
    Files { keep_edits: bool },
    Staged(Box<config::ConfigCandidate>),
    NetworkRecovery,
}

impl ReloadInput {
    fn reads_files(&self) -> bool {
        matches!(self, Self::Files { .. })
    }
}

type ReloadCandidate = (PreparedServers, Option<super::ConfigEditWatch>);

enum ReloadActivation {
    Applied,
    Restored,
    Shutdown,
}

struct Reload {
    trigger: ReloadTrigger,
    policy: crate::config::runtime_change::FlowPolicy,
    from_files: bool,
    from_api: bool,
}
impl ReloadTrigger {
    fn policy(&self) -> crate::config::runtime_change::FlowPolicy {
        if let Self::Api(request) = self
            && let Operation::Change(_, Mode::Switch(policy)) = &request.operation
        {
            return *policy;
        }
        Default::default()
    }
}
impl Supervisor<'_> {
    async fn supervise(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        let mut history = transactions::History::default();
        while let Some(trigger) = self.wait_to_reload(running, prepared).await? {
            let Some((input, reload)) = self.request(trigger, prepared, &history).await else {
                continue;
            };
            log::debug!(
                "reload.start api={} files={}",
                reload.from_api,
                reload.from_files
            );
            let attempt = self.reload(running, prepared, input, reload, &mut history);
            if !Box::pin(attempt).await? {
                break;
            }
        }
        Ok(())
    }
    async fn request(
        &mut self,
        mut trigger: ReloadTrigger,
        prepared: &mut PreparedServers,
        history: &transactions::History,
    ) -> Option<(ReloadInput, Reload)> {
        if !trigger.should_apply(prepared.generation.as_ref().map(|generation| generation.id)) {
            trigger.notify(ApiReloadOutcome::Stale);
            return None;
        }
        self.recovery.attempting(&trigger);
        let policy = trigger.policy();
        let input = match history.input(&mut trigger, prepared, &self.paths).await {
            Ok(input) => input,
            Err(outcome) => {
                trigger.notify(outcome);
                return None;
            }
        };
        let reload = Reload::new(trigger, policy, &input);
        Some((input, reload))
    }
    async fn reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        input: ReloadInput,
        reload: Reload,
        history: &mut transactions::History,
    ) -> io::Result<bool> {
        self.watches
            .refresh_for_reload(&mut self.changes, reload.from_files);
        let Some(candidate) = self
            .prepare_reload_candidate(running, prepared, input)
            .await?
        else {
            return Ok(false);
        };
        let mut candidate = match candidate {
            Ok(candidate) => candidate,
            Err(error) => return reload.reject(error),
        };
        let stage = reload.stage(prepared, &mut candidate.0, running, self.control.as_ref());
        if let Err(error) = Box::pin(stage).await {
            return reload.reject(error);
        }
        self.apply(running, prepared, candidate, reload, history)
            .await
    }
    async fn apply(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        (mut candidate, watcher): ReloadCandidate,
        reload: Reload,
        history: &mut transactions::History,
    ) -> io::Result<bool> {
        let activation = self.activate_reload(running, prepared, &mut candidate, &reload);
        // Keep replacement state out of the supervisor's native stack frame.
        match Box::pin(activation).await? {
            ReloadActivation::Shutdown => return Ok(false),
            ReloadActivation::Restored => {
                log::error!("reload.rolled_back activation failed, previous generation restored");
                reload.trigger.notify(ApiReloadOutcome::Rejected);
                return Ok(true);
            }
            ReloadActivation::Applied => {}
        }
        #[cfg(unix)]
        running.commit_tun_descriptors(&candidate);
        reload.finish_watches(&mut self.watches, &candidate, watcher);
        self.recovery.complete(&reload.trigger);
        history.record(prepared, &candidate);
        reload.commit(prepared, candidate).await;
        Ok(true)
    }
}
impl Reload {
    fn new(
        trigger: ReloadTrigger,
        policy: crate::config::runtime_change::FlowPolicy,
        input: &ReloadInput,
    ) -> Self {
        let from_files = input.reads_files();
        let from_api = matches!(input, ReloadInput::Staged(..));
        Self {
            trigger,
            policy,
            from_files,
            from_api,
        }
    }
    async fn stage(
        &self,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
        running: &mut RunningServers,
        control: Option<&ControlService>,
    ) -> io::Result<()> {
        stage_reload(prepared, candidate, running, control, self.from_api).await
    }
    fn finish_watches(
        &self,
        watches: &mut ConfigWatches,
        candidate: &PreparedServers,
        watcher: Option<super::ConfigEditWatch>,
    ) {
        finish_reload_watches(
            watches,
            &candidate.validated.reload_files,
            self.from_files,
            watcher,
        );
    }
    fn reject(self, error: io::Error) -> io::Result<bool> {
        reject_reload(self.trigger, self.from_api, error);
        Ok(true)
    }
    async fn commit(self, prepared: &mut PreparedServers, candidate: PreparedServers) {
        let mut retired = std::mem::replace(prepared, candidate);
        retired.certificates.shutdown().await;
        report_ready(io::stdout().lock());
        if let Some(generation) = &prepared.generation {
            log::info!("reload.applied generation={}", generation.id);
            self.trigger
                .notify(ApiReloadOutcome::Applied(generation.id));
        }
    }
}

async fn reload_work<T>(
    work: impl Future<Output = T>,
    shutdown: impl Future<Output = ()>,
    tun_failure: impl Future<Output = io::Error>,
) -> WaitOutcome<T> {
    tokio::select! {
        biased;
        _ = shutdown => WaitOutcome::Shutdown,
        _error = tun_failure => WaitOutcome::TunFailure(_error),
        _result = work => WaitOutcome::Ready(_result),
    }
}

fn reject_reload(trigger: ReloadTrigger, from_api: bool, error: io::Error) {
    log::warn!(
        "reload.rejected api={from_api} error_kind={:?} current servers retained",
        error.kind()
    );
    if from_api {
        eprintln!("Runtime edit rejected; current servers retained");
    } else {
        eprintln!("Reload rejected; current servers retained: {error}");
    }
    trigger.notify(ApiReloadOutcome::Rejected);
}

fn finish_reload_watches(
    watches: &mut ConfigWatches,
    paths: &[PathBuf],
    from_files: bool,
    edit_watcher: Option<super::ConfigEditWatch>,
) {
    if from_files {
        watches.activated(paths);
    } else {
        watches.activated_edit(paths, edit_watcher);
    }
}

fn report_ready(mut output: impl io::Write) {
    if let Err(error) = output.write_all(b"Servers ready\n") {
        log::warn!("Could not report server readiness: {error}");
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;

    struct ClosedPipe;

    impl io::Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_waits_for_a_live_underlay_and_retries_with_backoff() {
        use std::time::Duration;

        let mut recovery = Recovery::default();
        let (network, events) = tokio::sync::watch::channel((false, 1));
        let mut pending = Box::pin(recovery.pending(Some(events.clone())));
        assert!(futures::poll!(&mut pending).is_pending());
        network.send_replace((true, 2));
        assert_eq!(pending.await, 2);

        let trigger = ReloadTrigger::NetworkRecovery(2);
        recovery.attempting(&trigger);
        let mut retry = Box::pin(recovery.pending(Some(events.clone())));
        assert!(futures::poll!(&mut retry).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(retry.await, 2);

        check_completed(&mut recovery, trigger, events, network).await;
    }
    async fn check_completed(
        recovery: &mut Recovery,
        trigger: ReloadTrigger,
        events: tokio::sync::watch::Receiver<(bool, u64)>,
        network: tokio::sync::watch::Sender<(bool, u64)>,
    ) {
        recovery.complete(&trigger);
        let mut pending = Box::pin(recovery.pending(Some(events)));
        assert!(futures::poll!(&mut pending).is_pending());
        network.send_replace((true, 3));
        assert_eq!(pending.await, 3);
    }

    #[test]
    fn ready_status_keeps_running_with_closed_stdout() {
        report_ready(ClosedPipe);

        let mut output = Vec::new();
        report_ready(&mut output);
        assert_eq!(output, b"Servers ready\n");
    }
}

#[cfg(all(unix, test))]
mod tests;
