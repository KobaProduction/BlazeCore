//! Read and stage the candidate without discarding live edits.
use super::*;
type Sources = (
    config::ConfigCandidate,
    Option<std::sync::Arc<config::ConfigSource>>,
);
type Pending<T> = io::Result<Option<io::Result<T>>>;
impl Supervisor<'_> {
    pub(super) async fn prepare_reload_candidate(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
        input: ReloadInput,
    ) -> Pending<ReloadCandidate> {
        let from_files = input.reads_files();
        let (configs, file_source) = match self.read(running, prepared, input).await? {
            Some(Ok(configs)) => configs,
            Some(Err(error)) => return Ok(Some(Err(error))),
            None => return Ok(None),
        };
        let candidate = self
            .prepare_pending(running, prepared, configs, from_files)
            .await?;
        Ok(
            candidate
                .map(|result| result.and_then(|candidate| self.attach(candidate, file_source))),
        )
    }
    async fn read(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
        input: ReloadInput,
    ) -> Pending<Sources> {
        // Keep reconciling network changes while the configuration input is pending.
        let read = wait_with_reconciliation(
            reload_work(
                read_reload_input(&self.paths, prepared, input),
                self.shutdown.recv(),
                running.tun_failure(),
            ),
            self.network,
        )
        .await;
        self.finish(read, running, prepared).await
    }
    async fn prepare_pending(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
        configs: config::ConfigCandidate,
        from_files: bool,
    ) -> Pending<ReloadCandidate> {
        let pending = prepare_reload(
            &self.paths,
            configs,
            &mut self.watches,
            from_files,
            self.control,
            services(prepared, self.network),
        );
        let candidate = reload_work(
            Box::pin(pending),
            self.shutdown.recv(),
            running.tun_failure(),
        )
        .await;
        self.finish(Ok(candidate), running, prepared).await
    }
    fn attach(
        &self,
        (mut candidate, watcher): ReloadCandidate,
        file_source: Option<std::sync::Arc<config::ConfigSource>>,
    ) -> io::Result<ReloadCandidate> {
        #[cfg(target_os = "linux")]
        self.network
            .validate_native_wireguard(candidate.validated.linux_wireguard.as_ref())?;
        #[cfg(windows)]
        self.network
            .validate_native_wireguard(candidate.validated.windows_wireguard.as_ref())?;
        candidate.file_source = file_source;
        Ok((candidate, watcher))
    }
}
pub(super) async fn read_reload_input(
    paths: &[String],
    prepared: &PreparedServers,
    input: ReloadInput,
) -> io::Result<Sources> {
    match input {
        ReloadInput::NetworkRecovery => Ok((
            // Recreate the current services even when the configuration on disk is invalid.
            config::ConfigCandidate {
                configs: prepared.accepted_configs.clone(),
                source: prepared.config_source.clone(),
            },
            prepared.file_source.clone(),
        )),
        ReloadInput::Staged(candidate) => Ok((*candidate, prepared.file_source.clone())),
        ReloadInput::Files { keep_edits } => read_files(paths, prepared, keep_edits).await,
    }
}
async fn read_files(
    paths: &[String],
    prepared: &PreparedServers,
    keep_edits: bool,
) -> io::Result<Sources> {
    let loaded = config::load_config_candidate(paths, true).await?;
    let file_source = loaded.source.clone();
    let candidate = match (&prepared.config_source, &prepared.file_source) {
        (Some(active), Some(previous))
            if keep_edits
                && !std::sync::Arc::ptr_eq(active, previous)
                && file_source.as_deref() == Some(previous.as_ref()) =>
        {
            config::ConfigCandidate::from_active_source(active.clone()).await?
        }
        (Some(active), Some(previous)) if keep_edits && active != previous => {
            return Err(io::Error::other(
                "unsaved runtime changes conflict with file reload",
            ));
        }
        _ => loaded,
    };
    Ok((candidate, file_source))
}
fn services<'a>(
    prepared: &'a PreparedServers,
    network: &'a NetworkSession,
) -> crate::process::PreparationServices<'a> {
    crate::process::PreparationServices {
        previous_servers: Some(prepared),
        browser: &prepared.browser,
        network,
        resources: &prepared.resources,
        workers: prepared.workers,
        security: &prepared.security,
        egress: &prepared.egress,
    }
}
async fn prepare_reload(
    paths: &[String],
    candidate: config::ConfigCandidate,
    watches: &mut ConfigWatches,
    from_files: bool,
    control: &mut Option<ControlService>,
    services: crate::process::PreparationServices<'_>,
) -> io::Result<ReloadCandidate> {
    let mut edit_watcher = Ok(None);
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        if from_files {
            watches.discovered(paths, recovery, root);
        } else {
            edit_watcher = watches.watch_edit(paths, root);
        }
    };
    let configs = candidate.configs;
    let prior = services.previous_servers.map(|previous| &previous.dns);
    let mut next =
        prepare_tracking(paths, configs, prior, &mut discovered, control, services).await?;
    next.config_source = candidate.source;
    Ok((next, edit_watcher?))
}
#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
pub(super) async fn stage_reload(
    prepared: &mut PreparedServers,
    candidate: &mut PreparedServers,
    running: &mut RunningServers,
    control: Option<&ControlService>,
    from_api: bool,
) -> io::Result<()> {
    let pending = if from_api {
        Some(transactions::prepare_update(prepared, candidate, running).await?)
    } else {
        None
    };
    reserve_reload(prepared, candidate, control).await?;
    running.pending_update = pending;
    Ok(())
}
#[cfg(not(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
)))]
pub(super) async fn stage_reload(
    prepared: &mut PreparedServers,
    candidate: &mut PreparedServers,
    _running: &mut RunningServers,
    control: Option<&ControlService>,
    _from_api: bool,
) -> io::Result<()> {
    reserve_reload(prepared, candidate, control).await
}
async fn reserve_reload(
    prepared: &mut PreparedServers,
    candidate: &mut PreparedServers,
    control: Option<&ControlService>,
) -> io::Result<()> {
    blazecore_application::runtime::reserve(
        &mut crate::process::ReloadEffects {
            control,
            ..Default::default()
        },
        prepared,
        candidate,
        &mut RunningServers::default(),
    )
    .await
}
