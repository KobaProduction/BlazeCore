use super::*;
impl FlowRegistry {
    /// Called only after activation succeeds. A drain from an even older
    /// generation can still be using the same outbound.
    pub(crate) fn cancel_retired_outbounds(
        &self,
        generation: u64,
        changed: &std::collections::BTreeSet<&str>,
    ) {
        if changed.is_empty() || !self.close_on_selection {
            return;
        }
        let tokens: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .filter(|flow| {
                flow.generation < generation
                    && flow
                        .chains
                        .iter()
                        .any(|name| changed.contains(name.as_str()))
            })
            .map(|flow| flow.cancel.clone())
            .collect();
        for token in tokens {
            token.cancel();
        }
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) fn switch(
        self: &Arc<Self>,
        policy: crate::config::runtime_change::FlowPolicy,
        next: u64,
        retired: &mut crate::wireguard::Running,
    ) -> bool {
        use crate::config::runtime_change::FlowPolicy;
        match policy {
            FlowPolicy::Recheck => return false,
            FlowPolicy::Close => self.close_prior(next),
            FlowPolicy::Drain if retired.has_clients() => self.drain(next, retired),
            FlowPolicy::Drain => {}
        }
        true
    }
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    fn close_prior(&self, next: u64) {
        let prior: Vec<_> = self
            .state
            .lock()
            .entries
            .values()
            .filter(|flow| flow.generation < next)
            .map(|flow| flow.cancel.clone())
            .collect();
        for token in prior {
            token.cancel();
        }
    }
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    fn drain(self: &Arc<Self>, next: u64, retired: &mut crate::wireguard::Running) {
        let flows = Arc::downgrade(self);
        let mut clients = std::mem::take(retired);
        tokio::spawn(async move {
            while flows.upgrade().is_some_and(|registry| {
                registry
                    .state
                    .lock()
                    .entries
                    .values()
                    .any(|flow| flow.generation < next && !flow.cancel.is_cancelled())
            }) {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            clients.stop().await;
        });
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(crate) fn prior_policies(&self, generation: u64) -> Vec<Arc<FlowEntry>> {
        self.state
            .lock()
            .entries
            .values()
            .filter(|flow| {
                flow.generation < generation && flow.policy.is_some() && !flow.cancel.is_cancelled()
            })
            .cloned()
            .collect()
    }
}
