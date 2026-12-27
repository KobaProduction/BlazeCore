//! Apply, restore or terminate a staged replacement.
use super::*;
use blazecore_domain::runtime::Replacement;
fn retire_inbounds(old: &PreparedServers, new: &PreparedServers) {
    // Established flows may outlive their listener. Revoke removed scopes before client cleanup.
    let previous = old
        .generation
        .as_ref()
        .and_then(|generation| generation.managed_inbounds.as_deref());
    let current = new
        .generation
        .as_ref()
        .and_then(|generation| generation.managed_inbounds.as_deref());
    if let Some((previous, current)) = previous.zip(current) {
        previous.retire_replaced_by(current);
    }
}

impl Supervisor<'_> {
    pub(super) async fn activate_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
        reload: &Reload,
    ) -> io::Result<ReloadActivation> {
        let epoch = reload.trigger.recovery_epoch();
        let replacement = self.replace(running, prepared, candidate, epoch).await;
        let applied = matches!(&replacement, Replacement::Applied);
        if applied {
            retire_inbounds(prepared, candidate);
        }
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        {
            self.retire(running, prepared, candidate, reload.policy, applied)
                .await;
        }

        self.resolve(replacement, running, &[prepared, candidate])
            .await
    }
    async fn replace(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
        candidate: &mut PreparedServers,
        recovery_epoch: Option<u64>,
    ) -> Replacement<io::Error> {
        blazecore_application::runtime::replace(
            &mut crate::process::CancellableReplacement {
                effects: crate::process::ReloadEffects {
                    control: self.control.as_ref(),
                    recovery_epoch,
                    #[cfg(any(target_os = "linux", windows))]
                    network: Some(self.network),
                },
                shutdown: self.shutdown,
            },
            prepared,
            candidate,
            running,
        )
        .await
    }
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    async fn retire(
        &mut self,
        running: &mut RunningServers,
        old: &PreparedServers,
        new: &PreparedServers,
        policy: crate::config::runtime_change::FlowPolicy,
        applied: bool,
    ) {
        if let Some(mut update) = running.pending_update.take() {
            if applied {
                transactions::retire_outbounds(
                    policy,
                    &mut update.clients,
                    &running.routes,
                    self.control.as_ref(),
                    old,
                    new,
                )
                .await;
            }
            // Success swapped in the staged clients and left retirees here.
            // Rejection left the original clients running and the staged ones here.
            update.clients.stop().await;
        }
    }
    async fn resolve(
        &mut self,
        replacement: Replacement<io::Error>,
        running: &mut RunningServers,
        servers: &[&PreparedServers],
    ) -> io::Result<ReloadActivation> {
        match replacement {
            Replacement::Applied => Ok(ReloadActivation::Applied),
            Replacement::Cancelled => self.cancel_activation(running, servers).await,
            Replacement::Restored(error) => Self::restored(error),
            Replacement::RetirementFailed(error) => {
                let _ = self.shutdown(running, servers).await;
                Err(error)
            }
            Replacement::Failed {
                activation,
                restoration,
            } => {
                let cleanup = self.shutdown(running, servers).await;
                Err(Self::failure(activation, restoration, cleanup))
            }
        }
    }
    async fn cancel_activation(
        &mut self,
        running: &mut RunningServers,
        servers: &[&PreparedServers],
    ) -> io::Result<ReloadActivation> {
        self.shutdown(running, servers).await?;
        Ok(ReloadActivation::Shutdown)
    }
    fn restored(error: io::Error) -> io::Result<ReloadActivation> {
        eprintln!("Reload rejected; previous servers restored: {error}");
        Ok(ReloadActivation::Restored)
    }
    fn failure(
        activation: io::Error,
        restoration: io::Error,
        cleanup: io::Result<()>,
    ) -> io::Error {
        io::Error::other(format!(
            "Reload activation failed: {activation}; rollback failed: {restoration}; shutdown: {cleanup:?}"
        ))
    }
    async fn shutdown(
        &mut self,
        running: &mut RunningServers,
        servers: &[&PreparedServers],
    ) -> io::Result<()> {
        running
            .shutdown_network(servers, self.network, self.control.as_ref())
            .await
    }
}
