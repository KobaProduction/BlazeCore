//! Controller, network and readiness ordering for activation.
use super::*;
use blazecore_domain::runtime::Step;
impl blazecore_application::runtime::Effects for ActivationEffects<'_> {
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
            Step::StartCertificates => prepared.certificates.start().await,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            Step::AdmitConnections if running.pending_update.is_some() => {}
            Step::AdmitConnections => prepared.tcp.activate(),
            Step::ActivateNetwork => self.activate().await?,
            Step::CheckNativeNetwork => {
                #[cfg(any(target_os = "linux", windows))]
                self.check_native_network(prepared, running).await?;
            }
            Step::CheckTunWorkers => check_tun(running)?,
            Step::CommitReadiness => return self.commit(prepared, running),
            _ => return self.control_step(step, prepared).await,
        }
        Ok(())
    }
}

impl ActivationEffects<'_> {
    #[cfg(any(target_os = "linux", windows))]
    async fn check_native_network(
        &mut self,
        prepared: &PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        if !has_native_wireguard(prepared) {
            return Ok(());
        }
        running.native_readiness = NativeReadiness::Failed;
        let network = self.network.as_deref().ok_or_else(|| {
            io::Error::other("native WireGuard readiness requires the process network session")
        })?;
        let checkpoint = network
            .check_native_readiness(prepared.resources.network_revision())
            .await?;
        running.native_readiness = NativeReadiness::Verified(checkpoint);
        Ok(())
    }

    fn commit_readiness(
        &self,
        prepared: &PreparedServers,
        update: impl FnOnce(),
    ) -> io::Result<()> {
        let publish = || {
            prepared.dns.publish_fake_pools();
            update();
        };
        if let (Some(control), Some(generation)) = (self.control, &prepared.generation) {
            return control.runtime.commit_readiness(generation.id, publish);
        }
        publish();
        Ok(())
    }

    async fn start_api(&mut self, prepared: &PreparedServers) -> io::Result<()> {
        if prepared.generation.is_some()
            && let (Some(control), Some(api), Some(reload)) =
                (self.control, self.api.as_mut(), self.api_reload)
            && !control.runtime.config.listeners.is_empty()
        {
            **api = Some(
                crate::clash_api::ApiService::start(
                    control.runtime.clone(),
                    &prepared.egress,
                    &prepared.resources,
                    reload.clone(),
                )
                .await?,
            );
        }
        Ok(())
    }
}

fn check_tun(running: &mut RunningServers) -> io::Result<()> {
    use futures::FutureExt;
    // A completed task must be observed even if this poll exhausted its task budget.
    if let Some(error) = tokio::task::unconstrained(running.tun_failure()).now_or_never() {
        return Err(error);
    }
    Ok(())
}
impl ActivationEffects<'_> {
    async fn control_step(&mut self, step: Step, prepared: &PreparedServers) -> io::Result<()> {
        match (step, self.control, &prepared.generation) {
            (Step::BeginActivation, Some(control), Some(generation)) => {
                control.runtime.begin_activation(generation).await?;
            }
            (Step::Publish, Some(control), Some(generation)) => {
                control.runtime.publish(generation.clone()).await?;
            }
            (Step::StartApi, _, _) => self.start_api(prepared).await?,
            (Step::ResumeControl, Some(control), _) => control.runtime.resume().await?,
            (Step::BeginActivation | Step::Publish | Step::ResumeControl, _, _) => {}
            _ => return Err(io::Error::other("unsupported activation lifecycle stage")),
        }
        Ok(())
    }
    async fn activate(&mut self) -> io::Result<()> {
        if let Some(network) = self.network.as_mut() {
            network.activate().await?;
        }
        Ok(())
    }
    fn commit(&self, prepared: &PreparedServers, running: &mut RunningServers) -> io::Result<()> {
        // Commit the candidate before readiness becomes observable, but
        // only once the network and controller fences have succeeded.
        let publish = || {
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            if let Some(update) = &mut running.pending_update {
                update.publish(prepared, &mut running.wireguard, &running.routes);
            }
        };
        #[cfg(any(target_os = "linux", windows))]
        if has_native_wireguard(prepared) {
            return running
                .native_readiness
                .commit(prepared.resources.network_revision(), || {
                    self.commit_readiness(prepared, publish)
                });
        }
        self.commit_readiness(prepared, publish)
    }
}
