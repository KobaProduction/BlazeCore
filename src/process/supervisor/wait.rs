//! Preserve pending input and debounce deadlines during network reconciliation.
use super::*;

fn network_failure(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    io::Error::other(format!(
        "managed network changed: {error}; shutdown: {cleanup:?}"
    ))
}

impl Supervisor<'_> {
    pub(super) async fn wait_to_reload(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<Option<ReloadTrigger>> {
        let change = self.change(running, prepared).await;
        let Some(trigger) = self.finish(change, running, prepared).await? else {
            return Ok(None);
        };
        if !matches!(trigger, ReloadTrigger::Watch) {
            return Ok(Some(trigger));
        }
        let debounce = self.debounce(running).await;
        self.finish(debounce, running, prepared)
            .await
            .map(|done| done.map(|()| trigger))
    }
    async fn change(
        &mut self,
        running: &mut RunningServers,
        prepared: &mut PreparedServers,
    ) -> io::Result<WaitOutcome<ReloadTrigger>> {
        let reconnect = self.network.reconnect_events();
        let changes = async {
            tokio::select! {
                biased;
                _ = self.reload.recv() => ReloadTrigger::Signal,
                Some(_request) = self.api_requests.recv() => ReloadTrigger::Api(_request),
                _ = remote_rule_change(prepared) => ReloadTrigger::RemoteRules,
                _ = self.watches.changed(&mut self.changes) => ReloadTrigger::Watch,
                _epoch = self.recovery.pending(reconnect) => ReloadTrigger::NetworkRecovery(_epoch),
            }
        };
        let pending = reload_work(changes, self.shutdown.recv(), running.tun_failure());
        wait_with_reconciliation(pending, self.network).await
    }
    async fn debounce(&mut self, running: &mut RunningServers) -> io::Result<WaitOutcome<()>> {
        let changes = async {
            tokio::select! {
                biased;
                _ = self.reload.recv() => {}
                _ = self.watches.debounce(&mut self.changes) => {}
            }
        };
        let pending = reload_work(changes, self.shutdown.recv(), running.tun_failure());
        wait_with_reconciliation(pending, self.network).await
    }
    pub(super) async fn finish<T>(
        &mut self,
        outcome: io::Result<WaitOutcome<T>>,
        running: &mut RunningServers,
        prepared: &PreparedServers,
    ) -> io::Result<Option<T>> {
        match outcome {
            Ok(WaitOutcome::Shutdown) => {
                log::info!("runtime.stopping reason=signal");
                self.cleanup(running, prepared).await?;
                Ok(None)
            }
            Ok(WaitOutcome::TunFailure(error)) => {
                log::error!("runtime.tun_failed error_kind={:?}", error.kind());
                let _ = self.cleanup(running, prepared).await;
                Err(error)
            }
            Ok(WaitOutcome::Ready(result)) => Ok(Some(result)),
            Err(error) => {
                log::error!("runtime.network_failed error_kind={:?}", error.kind());
                let cleanup = self.cleanup(running, prepared).await;
                Err(network_failure(error, cleanup))
            }
        }
    }
    async fn cleanup(
        &mut self,
        running: &mut RunningServers,
        prepared: &PreparedServers,
    ) -> io::Result<()> {
        running
            .shutdown_network(&[prepared], self.network, self.control.as_ref())
            .await
    }
}
