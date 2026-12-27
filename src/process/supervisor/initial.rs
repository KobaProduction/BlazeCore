//! Prepare, activate and report the first generation.
use super::*;
use crate::process::{ActivationEffects, PreparationServices};
fn tracked(
    mut prepared: PreparedServers,
    source: Option<std::sync::Arc<config::ConfigSource>>,
) -> PreparedServers {
    prepared.file_source = source.clone();
    prepared.config_source = source;
    prepared
}
impl blazecore_application::runtime::StartupMonitor for ShutdownSignals {
    async fn shutdown_requested(&mut self) -> bool {
        use futures::FutureExt;
        tokio::task::unconstrained(self.recv())
            .now_or_never()
            .is_some()
    }
}

async fn prepare_initial_candidate(
    paths: &[String],
    candidate: config::ConfigCandidate,
    watches: &mut ConfigWatches,
    control: &mut Option<ControlService>,
    services: PreparationServices<'_>,
) -> io::Result<PreparedServers> {
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    let prepared = prepare_tracking(
        paths,
        candidate.configs,
        None,
        &mut discovered,
        control,
        services,
    )
    .await?;
    Ok(tracked(prepared, candidate.source))
}

impl desktop_initial::Effects for Supervisor<'_> {
    type Configs = config::ConfigCandidate;
    type Candidate = PreparedServers;
    type Error = io::Error;

    async fn load_configs_unless_shutdown(&mut self) -> io::Result<Option<Self::Configs>> {
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => Ok(None),
            _result = config::load_config_candidate(&self.paths, true) => _result.map(Some),
        }
    }

    async fn prepare_network_session(&mut self, configs: &Self::Configs) -> io::Result<()> {
        let initial_factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            &self.resources,
            self.workers,
            self.security.clock(),
            &self.egress,
        );
        *self.network = NetworkSession::prepare(&configs.configs, &initial_factory).await?;
        self.egress = self.network.egress();
        Ok(())
    }

    async fn prepare_tracked_candidate_unless_shutdown(
        &mut self,
        candidate: Self::Configs,
    ) -> io::Result<Option<PreparedServers>> {
        let services = PreparationServices {
            previous_servers: None,
            browser: &self.browser,
            network: self.network,
            resources: &self.resources,
            workers: self.workers,
            security: &self.security,
            egress: &self.egress,
        };
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => Ok(None),
            result = prepare_initial_candidate(
                &self.paths, candidate, &mut self.watches, self.control, services,
            ) => result.map(Some),
        }
    }

    async fn prepare_and_attach_network(
        &mut self,
        _prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        self.network
            .prepare_native_wireguard(_prepared.validated.linux_wireguard.clone())
            .await?;
        #[cfg(windows)]
        self.network
            .prepare_native_wireguard(_prepared.validated.windows_wireguard.clone())
            .await?;
        self.network.prepare_network().await?;
        #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
        {
            _prepared.services.capture = self.network.capture_attachment();
        }
        Ok(())
    }

    fn reserve_listeners(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        prepared.tcp = TcpListeners::prepare_with_egress(
            &prepared.validated.configs,
            &TcpListeners::default(),
            &[],
            &prepared.egress,
        )?;
        Ok(())
    }

    fn activate_reload_watches(&mut self, prepared: &PreparedServers) {
        self.watches.activated(&prepared.validated.reload_files);
    }
}

impl Supervisor<'_> {
    pub(super) async fn prepare_initial(&mut self) -> io::Result<Option<PreparedServers>> {
        desktop_initial::prepare(self).await
    }

    pub(super) async fn start_initial(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        self.before_workers(running, prepared).await?;
        if !self.start(running, prepared).await? {
            return Ok(false);
        }
        self.finish_initial(running, prepared).await
    }
    async fn before_workers(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        blazecore_application::runtime::before_workers(
            blazecore_domain::runtime::Mode::Initial,
            &mut ActivationEffects {
                control: self.control.as_ref(),
                api: Some(self.api),
                api_reload: Some(&self.api_reload),
                network: Some(self.network),
            },
            prepared,
            running,
        )
        .await
        .map_err(|failure| failure.error)
    }
    async fn start(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        let started = tokio::select! {
            biased;
            _ = self.shutdown.recv() => {
                running.shutdown_network(&[prepared], self.network, self.control.as_ref()).await?;
                return Ok(false);
            }
            _result = running.start(prepared) => _result,
        };
        if let Err(error) = started {
            let _ = running
                .shutdown_network(&[prepared], self.network, self.control.as_ref())
                .await;
            return Err(error);
        }
        Ok(true)
    }
    async fn finish_initial(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        let activation = blazecore_application::runtime::finish_initial(
            &mut ActivationEffects {
                control: self.control.as_ref(),
                api: Some(self.api),
                api_reload: Some(&self.api_reload),
                network: Some(self.network),
            },
            prepared,
            running,
            self.shutdown,
        )
        .await;
        self.completed(activation, running, prepared).await
    }
    async fn completed(
        &mut self,
        activation: Result<bool, blazecore_domain::runtime::Failure<io::Error>>,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<bool> {
        if matches!(activation, Ok(true)) {
            #[cfg(unix)]
            running.commit_tun_descriptors(prepared);
            report_ready(io::stdout().lock());
            return Ok(true);
        }
        let cleanup = running
            .shutdown_network(&[prepared], self.network, self.control.as_ref())
            .await;
        match activation {
            Ok(active) => cleanup.map(|()| active),
            Err(failure) => Err(activation_error(failure, cleanup)),
        }
    }
}
fn activation_error(
    failure: blazecore_domain::runtime::Failure<io::Error>,
    cleanup: io::Result<()>,
) -> io::Error {
    use blazecore_domain::runtime::Step;
    let context = match failure.step {
        Step::ResumeControl | Step::CommitReadiness => "controller activation failed",
        Step::CheckTunWorkers => "TUN failed during startup",
        _ => "managed network activation failed",
    };
    io::Error::other(format!(
        "{context}: {}; shutdown: {cleanup:?}",
        failure.error,
    ))
}
