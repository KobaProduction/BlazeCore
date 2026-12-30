//! Client endpoints are owned by exactly one running generation. Preparing
//! a replacement borrows existing connectors, but only commit moves workers.
use super::{Arc, Connector, DnsRegistry, Prepared, Running, WireguardDeviceConfig, stdio};

fn binding(config: &WireguardDeviceConfig) -> bool {
    config.inbound.is_some() || config.listen.is_some()
}

use super::live::equivalent;

impl Running {
    fn needs_start(&mut self, active: &Running, endpoint: &super::PreparedEndpoint) -> bool {
        let bound = binding(&endpoint.config);
        let retained = active.contains_connector(&endpoint.connector);
        if retained && bound {
            self.retained_bindings.push(endpoint.connector.clone());
        }
        !bound && !retained
    }
    fn contains_connector(&self, connector: &Arc<Connector>) -> bool {
        self.endpoints
            .iter()
            .any(|worker| Arc::ptr_eq(&worker.connector, connector))
    }

    /// Keep the intersection on both activation and restoration. Only workers
    /// that own conflicting binds must release their socket before start.
    pub(crate) async fn release_bindings(&mut self, staged: &Running) {
        let (retained, removed) = self.endpoints.drain(..).partition(|worker| {
            !worker.bound
                || staged
                    .retained_bindings
                    .iter()
                    .any(|connector| Arc::ptr_eq(connector, &worker.connector))
        });
        self.endpoints = retained;
        let mut retired = Running {
            endpoints: removed,
            ..Running::default()
        };
        retired.stop_endpoints().await;
    }
}

impl Prepared {
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    pub(crate) fn retains_bindings(&self, running: &Running) -> bool {
        self.endpoints
            .iter()
            .filter(|endpoint| binding(&endpoint.config))
            .all(|endpoint| running.contains_connector(&endpoint.connector))
    }

    pub(crate) fn attach_routes(&mut self, routes: &crate::routing::live::Table) {
        for endpoint in &mut self.endpoints {
            if binding(&endpoint.config) {
                endpoint.routes = Some(routes.clone());
            }
        }
    }

    pub(crate) async fn start_bindings(
        &self,
        dns: &mut DnsRegistry,
        running: &mut Running,
    ) -> stdio::Result<()> {
        for endpoint in &self.endpoints {
            if binding(&endpoint.config) && !running.contains_connector(&endpoint.connector) {
                running.endpoints.push(endpoint.start(dns).await?);
            }
        }
        Ok(())
    }

    pub(super) fn reusable_connector(
        &self,
        config: &WireguardDeviceConfig,
    ) -> Option<Arc<Connector>> {
        self.endpoints
            .iter()
            .find(|old| equivalent(&old.config, config) && old.connector.active.lock().is_some())
            .map(|old| old.connector.clone())
    }

    fn validate_probes(&self, active: &Running) -> stdio::Result<()> {
        if self.echo_probes.len() != active.echo_probes.len()
            || !self
                .echo_probes
                .iter()
                .zip(&active.echo_probes)
                .all(|(probe, worker)| probe.compatible(worker))
        {
            return Err(stdio::Error::other("TUN probe listener changed"));
        }
        Ok(())
    }
    pub(in crate::wireguard) async fn stage_endpoints(
        &self,
        dns: &mut DnsRegistry,
        active: &Running,
    ) -> stdio::Result<Running> {
        self.validate_probes(active)?;
        let mut staged = Running::default();
        for endpoint in &self.endpoints {
            if !staged.needs_start(active, endpoint) {
                continue;
            }
            match endpoint.start(dns).await {
                Ok(worker) => staged.endpoints.push(worker),
                Err(error) => {
                    staged.stop_endpoints().await;
                    return Err(error);
                }
            }
        }
        Ok(staged)
    }

    pub(in crate::wireguard) fn retain_endpoints(
        &self,
        active: &mut Running,
        mut staged: Running,
    ) -> Running {
        let (retained, retired) = active.endpoints.drain(..).partition::<Vec<_>, _>(|worker| {
            self.endpoints
                .iter()
                .any(|endpoint| Arc::ptr_eq(&worker.connector, &endpoint.connector))
        });
        active.endpoints = retired;
        staged.retained_bindings.clear();
        staged.endpoints.extend(retained);
        staged.echo_probes = std::mem::take(&mut active.echo_probes);
        for (probe, worker) in self.echo_probes.iter().zip(&staged.echo_probes) {
            probe.publish(worker);
        }
        staged
    }
}
