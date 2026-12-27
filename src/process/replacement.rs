//! Cancellable replacement of a prepared server generation.
use super::*;
use blazecore_application::runtime::Effects;
use blazecore_domain::runtime::Step;
impl blazecore_application::runtime::Effects for CancellableReplacement<'_, '_> {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        blazecore_application::runtime::Effects::perform(&mut self.effects, step, prepared, running)
            .await
    }
}

impl blazecore_application::runtime::ReplacementEffects for CancellableReplacement<'_, '_> {
    async fn phase(
        &mut self,
        phase: blazecore_domain::runtime::Phase,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> blazecore_application::runtime::PhaseResult<io::Error> {
        use blazecore_application::runtime::{PhaseResult, replacement_phase};
        tokio::select! {
            biased;
            _ = self.shutdown.recv() => PhaseResult::Cancelled,

            // A replacement may restart listeners while the supervisor is still polling reload.
            // Keep the phase state on the heap to bound that nested call's stack use.
            _result = Box::pin(async {
                if phase == blazecore_domain::runtime::Phase::Restoring {
                    self.effects.recovery_epoch = None;
                    #[cfg(any(target_os = "linux", windows))]
                    if running.native_readiness == NativeReadiness::Failed {
                        return Err(io::Error::other(
                            "cannot restore while the shared native WireGuard lease is unverified",
                        ));
                    }
                }
                replacement_phase(phase, &mut self.effects, previous, candidate, running).await
            }) => PhaseResult::Completed(_result),
        }
    }

    async fn pair(
        &mut self,
        step: blazecore_domain::runtime::PairStep,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        blazecore_application::runtime::ReplacementEffects::pair(
            &mut self.effects,
            step,
            previous,
            candidate,
        )
        .await
    }

    async fn retry_workers(
        &mut self,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        running.start_retry(prepared).await
    }
}

impl blazecore_application::runtime::Effects for ReloadEffects<'_> {
    type Prepared = PreparedServers;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        match step {
            Step::CheckpointWarning => self.checkpoint(prepared).await,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            Step::WaitQuic if running.retains_listeners() => Ok(()),
            Step::WaitQuic => running.quic_retirements.wait().await,
            Step::DeferAdmission => {
                prepared.tcp.defer_admission();
                Ok(())
            }
            Step::ShutdownCertificates => {
                prepared.certificates.shutdown().await;
                Ok(())
            }
            _ => Box::pin(self.transition(step, prepared, running)).await,
        }
    }
}

impl blazecore_application::runtime::ReplacementEffects for ReloadEffects<'_> {
    async fn pair(
        &mut self,
        step: blazecore_domain::runtime::PairStep,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::PairStep;
        match step {
            PairStep::ReserveListeners => reserve(previous, candidate)?,
            PairStep::RetainSharedListeners => previous.tcp.retain_shared(&candidate.tcp),
            PairStep::RetireUnusedCertificates => {
                previous
                    .certificates
                    .retire_unused(&candidate.certificates)
                    .await
            }
            PairStep::ReleaseCandidateListeners => candidate.tcp = TcpListeners::default(),
            PairStep::PreserveDescriptors => {
                // The session retains declarations until a generation commits them.
            }
        }
        Ok(())
    }

    async fn retry_workers(
        &mut self,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        running.start_retry(prepared).await
    }
}
fn reserve(previous: &PreparedServers, candidate: &mut PreparedServers) -> io::Result<()> {
    candidate.tcp = TcpListeners::prepare_with_egress(
        &candidate.validated.configs,
        &previous.tcp,
        &previous.certificates.listener_addresses(),
        &candidate.egress,
    )?;
    Ok(())
}
impl ReloadEffects<'_> {
    async fn checkpoint(&self, prepared: &PreparedServers) -> io::Result<()> {
        if let Err(error) = prepared.dns.checkpoint().await {
            log::warn!("Reload Fake DNS checkpoint failed; continuing: {error}");
        }
        Ok(())
    }
    async fn transition(
        &mut self,
        step: Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        match step {
            Step::ConfigureLimits
            | Step::StartClock
            | Step::BindCertificates
            | Step::StartReporting
            | Step::StartWireguard
            | Step::StartListeners
            | Step::StopClock
            | Step::StopListeners
            | Step::StopWireguard
            | Step::DropReporting => WorkerEffects.perform(step, prepared, running).await,
            _ => self.activate(step, prepared, running).await,
        }
    }
    async fn activate(
        &mut self,
        step: Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        if step == Step::Publish {
            self.check_epoch().await?
        }
        ActivationEffects {
            control: self.control,
            api: None,
            api_reload: None,
            #[cfg(any(target_os = "linux", windows))]
            network: self.network.as_deref_mut(),
            #[cfg(not(any(target_os = "linux", windows)))]
            network: None,
        }
        .perform(step, prepared, running)
        .await
    }
    async fn check_epoch(&mut self) -> io::Result<()> {
        if let Some(epoch) = self.recovery_epoch {
            #[cfg(any(target_os = "linux", windows))]
            if let Some(network) = self.network.as_mut() {
                network.check_reconnect_epoch(epoch).await?;
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            let _ = epoch;
        }
        Ok(())
    }
}
