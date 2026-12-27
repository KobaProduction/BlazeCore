//! Worker transitions shared by startup and reload.
use super::*;
use blazecore_domain::runtime::Step;
#[cfg(any(unix, windows))]
impl WorkerEffects {
    async fn wireguard(
        step: blazecore_domain::runtime::Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        if let Some(update) = &running.pending_update {
            let wireguard = &mut running.wireguard;
            let routes = &running.routes;
            let clients = &update.clients;
            return Self::update_bindings(step, prepared, wireguard, routes, clients).await;
        }
        if matches!(step, Step::StopWireguard) {
            running.wireguard.stop().await;
            return Ok(());
        }
        Self::start_wireguard(prepared, running).await
    }

    async fn start_wireguard(
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        prepared.wireguard.attach_routes(&running.routes);
        prepared
            .wireguard
            .start(&mut prepared.dns, &mut running.wireguard)
            .await
    }
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    async fn update_bindings(
        step: Step,
        prepared: &mut PreparedServers,
        running: &mut crate::wireguard::Running,
        routes: &crate::routing::live::Table,
        clients: &crate::wireguard::Running,
    ) -> io::Result<()> {
        if matches!(step, Step::StopWireguard) {
            running.release_bindings(clients).await;
            return Ok(());
        }
        prepared.wireguard.attach_routes(routes);
        prepared
            .wireguard
            .start_bindings(&mut prepared.dns, running)
            .await
    }
}

impl blazecore_application::runtime::Effects for WorkerEffects {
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
            Step::ConfigureLimits => Self::configure(prepared)?,
            Step::StartClock => Self::clock(prepared, running).await,
            Step::BindCertificates => prepared.certificates.bind_pending().await?,
            Step::StartReporting => running.start_reporting(prepared),
            Step::StartWireguard | Step::StopWireguard => {
                #[cfg(any(unix, windows))]
                Box::pin(Self::wireguard(step, prepared, running)).await?;
            }
            Step::StopClock => running.stop_clock().await,
            Step::StartListeners | Step::StopListeners => {
                Self::listeners(step, prepared, running).await?
            }
            Step::DropReporting => running.drop_reporting(),
            _ => return Err(io::Error::other("unsupported worker lifecycle stage")),
        }
        Ok(())
    }
}
impl WorkerEffects {
    fn configure(prepared: &PreparedServers) -> io::Result<()> {
        prepared
            .resources
            .configure(prepared.validated.global_limits)
    }
    async fn clock(prepared: &mut PreparedServers, running: &mut RunningServers) {
        let factory = ClientTransportFactory::new(
            &prepared.resources,
            prepared.workers,
            prepared.security.clock(),
            &prepared.egress,
        );
        running.ntp = Some(
            prepared
                .services
                .ntp
                .start(&factory, prepared.dns.forbidden_ranges().to_vec().into())
                .await,
        );
    }
    async fn listeners(
        step: Step,
        prepared: &mut PreparedServers,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        if running.retains_listeners() {
            return Ok(());
        }
        if matches!(step, Step::StartListeners) {
            // Keep TUN and socket startup state out of every nested reload and rollback step.
            return Box::pin(running.start_listeners(prepared)).await;
        }
        Self::stop_listeners(running).await;
        Ok(())
    }

    async fn stop_listeners(running: &mut RunningServers) {
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        if running.pending_update.is_some() {
            running.stop_socket_listeners().await;
            return;
        }
        running.stop_listeners().await;
    }
}
impl RunningServers {
    fn start_reporting(&mut self, prepared: &PreparedServers) {
        self.reporter = Some(resources::ResourceReporter::start(&prepared.resources));
        self.dns_snapshots = Some(prepared.dns.snapshot_task());
    }
    fn drop_reporting(&mut self) {
        self.reporter = None;
        self.dns_snapshots = None;
    }
}
