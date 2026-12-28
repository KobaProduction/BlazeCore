//! Listener lifetimes, TUN descriptors and orderly shutdown.
use super::*;
use crate::tcp::tcp_server::{InternalInbounds, start_servers_with_listeners};
impl RunningServers {
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(super) fn retains_listeners(&self) -> bool {
        self.pending_update
            .as_ref()
            .is_some_and(|update| update.keep_listeners)
    }

    #[cfg(unix)]
    pub(super) fn use_inherited_tun_fds(&mut self, inherited_tun_fds: InheritedTunFds) {
        self.inherited_tun_fds = inherited_tun_fds;
    }

    #[cfg(unix)]
    pub(super) fn commit_tun_descriptors(&mut self, prepared: &PreparedServers) {
        self.inherited_tun_fds.commit(prepared);
    }

    pub(super) async fn shutdown_network(
        &mut self,
        registries: &[&PreparedServers],
        network: &mut crate::desktop::NetworkSession,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        finish_shutdown(
            blazecore_application::runtime::shutdown_process(
                &mut ShutdownEffects(std::marker::PhantomData),
                &mut ShutdownResources {
                    registries,
                    network: Some(network),
                    control,
                },
                self,
                true,
            )
            .await,
        )
    }

    pub(super) async fn tun_failure(&mut self) -> io::Error {
        #[cfg(any(unix, windows))]
        if !self.tun.is_empty() {
            let (result, index, _) =
                futures::future::select_all(self.tun.iter_mut().map(crate::tun::TunTask::task_mut))
                    .await;
            drop(self.tun.swap_remove(index));
            return match result {
                Ok(Err(error)) => error,
                Ok(Ok(())) => io::Error::other("TUN service stopped unexpectedly"),
                Err(error) => io::Error::other(error),
            };
        }
        std::future::pending().await
    }

    #[cfg(test)]
    pub(super) async fn shutdown(&mut self, registries: &[&PreparedServers]) -> io::Result<()> {
        finish_shutdown(
            blazecore_application::runtime::shutdown_process(
                &mut ShutdownEffects(std::marker::PhantomData),
                &mut ShutdownResources {
                    registries,
                    network: None,
                    control: None,
                },
                self,
                false,
            )
            .await,
        )
    }

    #[cfg(test)]
    pub(super) async fn stop(&mut self) {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
        self.stop_listeners().await;
        #[cfg(any(unix, windows))]
        self.wireguard.stop().await;
        self.reporter = None;
        self.dns_snapshots = None;
    }

    pub(super) async fn stop_listeners(&mut self) {
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        {
            self.pending_update = None;
            self.routes = Default::default();
        }
        #[cfg(any(unix, windows))]
        self.stop_tun().await;
        self.stop_socket_listeners().await;
    }

    #[cfg(any(unix, windows))]
    async fn stop_tun(&mut self) {
        for task in &mut self.tun {
            task.request_stop();
        }
        // A cancelled reload can resume shutdown using the same handles.
        while let Some(task) = self.tun.last_mut() {
            let _ = task.task_mut().await;
            drop(self.tun.pop());
        }
    }

    pub(super) async fn stop_socket_listeners(&mut self) {
        for task in &self.listeners {
            task.abort();
        }
        while let Some(task) = self.listeners.last_mut() {
            let _ = task.await;
            drop(self.listeners.pop());
        }
    }

    pub(super) async fn start(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        blazecore_application::runtime::start_workers(
            blazecore_domain::runtime::Mode::Initial,
            &mut WorkerEffects,
            prepared,
            self,
        )
        .await
        .map_err(|failure| failure.error)
    }

    pub(super) async fn start_listeners(
        &mut self,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        let mut internal =
            InternalInbounds::prepare_listeners(&prepared.validated.configs, &mut prepared.dns);
        for index in 0..prepared.validated.configs.len() {
            let config = &prepared.validated.configs[index];
            if matches!(config, ResolvedConfig::Server(server) if InternalInbounds::is_child(server))
            {
                continue;
            }
            self.start_listener(config.clone(), prepared, &mut internal)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn start_listener(
        &mut self,
        config: ResolvedConfig,
        prepared: &mut PreparedServers,
        internal: &mut InternalInbounds,
    ) -> io::Result<()> {
        #[cfg(any(unix, windows))]
        if let ResolvedConfig::TunServer(config) = config {
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux"))
            ))]
            if self.pending_update.is_some() {
                return Ok(());
            }
            return Box::pin(self.start_tun(config, prepared)).await;
        }
        self.start_socket(config, prepared, internal).await
    }
    async fn start_socket(
        &mut self,
        config: ResolvedConfig,
        prepared: &mut PreparedServers,
        internal: &mut InternalInbounds,
    ) -> io::Result<()> {
        let resolver = resolve_server(&mut prepared.dns, &config);
        let security = &prepared.security;
        let factory = self.transport(
            &prepared.resources,
            prepared.workers,
            security.clock(),
            &prepared.egress,
            prepared.generation.as_deref(),
        );
        let tcp = &mut prepared.tcp;
        let startup =
            start_servers_with_listeners(config, resolver, tcp, &factory, security, internal);
        self.listeners
            .extend(self.quic_retirements.track(startup).await?);
        Ok(())
    }
    fn transport<'a>(
        &self,
        resources: &'a Arc<resources::ResourceScope>,
        workers: WorkerCount,
        clock: &'a Arc<crate::clock::RuntimeClock>,
        egress: &'a EgressSockets,
        generation: Option<&'a crate::control::runtime::Generation>,
    ) -> ClientTransportFactory<'a> {
        let factory = ClientTransportFactory::new(resources, workers, clock, egress);
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux"))
        ))]
        let factory = factory.with_routes(self.routes.clone());
        factory.with_managed_inbounds(generation.and_then(|g| g.managed_inbounds.as_deref()))
    }
    #[cfg(any(unix, windows))]
    async fn start_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        config.stack.validate_compiled_support()?;
        #[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
        if config.stack == crate::config::tun::TunStack::RawIp
            && (config.linux_packet_bridge || !cfg!(feature = "flow-stack"))
        {
            return self.start_raw(config, prepared).await;
        }
        #[cfg(any(not(target_os = "linux"), feature = "flow-stack"))]
        return self.start_flow_tun(config, prepared).await;
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        {
            let _ = prepared;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "stack: raw_ip requires the wireguard or amneziawg Cargo feature",
            ))
        }
    }
    #[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
    async fn start_raw(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        let fd = match config.device_fd {
            Some(fd) => self
                .inherited_tun_fds
                .worker_fd(&mut prepared.services.tun_fds, fd)?,
            None => None,
        };
        let task = crate::tun::start_raw_tun(fd, config).await?;
        self.tun.push(task);
        Ok(())
    }
    #[cfg(all(
        any(unix, windows),
        any(not(target_os = "linux"), feature = "flow-stack")
    ))]
    async fn start_flow_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        prepared: &mut PreparedServers,
    ) -> io::Result<()> {
        let resolver = prepared.dns.get_for_server(config.dns.as_ref());
        let factory = self.transport(
            &prepared.resources,
            prepared.workers,
            prepared.security.clock(),
            &prepared.egress,
            None,
        );
        self.dispatch_tun(config, resolver, &mut prepared.services, &factory)
            .await
    }

    #[cfg(all(
        any(unix, windows),
        any(not(target_os = "linux"), feature = "flow-stack")
    ))]
    async fn dispatch_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        resolver: Arc<dyn crate::resolver::Resolver>,
        services: &mut GenerationResources,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if config.auto_route {
            if let Some(capture) = &services.capture {
                return capture
                    .start_tun(config, resolver, factory, &mut self.tun)
                    .await;
            }
            #[cfg(target_os = "linux")]
            return Err(io::Error::other("managed TUN ingress is missing"));
        }
        self.launch_tun(config, resolver, services, factory).await
    }
    #[cfg(all(
        any(unix, windows),
        any(not(target_os = "linux"), feature = "flow-stack")
    ))]
    async fn launch_tun(
        &mut self,
        config: crate::config::ResolvedTunConfig,
        resolver: Arc<dyn crate::resolver::Resolver>,
        _services: &mut GenerationResources,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<()> {
        #[cfg(unix)]
        let task = self
            .launch_unix(config, resolver, _services, factory)
            .await?;
        #[cfg(windows)]
        let task = crate::tun::start_tun_server_for_workers(config, resolver, factory).await?;
        self.tun.push(task);
        Ok(())
    }
    #[cfg(all(unix, any(not(target_os = "linux"), feature = "flow-stack")))]
    async fn launch_unix(
        &mut self,
        mut config: crate::config::ResolvedTunConfig,
        resolver: Arc<dyn crate::resolver::Resolver>,
        services: &mut GenerationResources,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<crate::tun::TunTask> {
        let owned_fd = match config.device_fd {
            Some(fd) => self
                .inherited_tun_fds
                .worker_fd(&mut services.tun_fds, fd)?,
            None => None,
        };
        if owned_fd.is_some() {
            config.device_fd = None;
        }
        crate::tun::start_tun_server_with_fd(config, resolver, owned_fd, factory).await
    }

    pub(super) async fn start_retry(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Initial synchronization must not consume the listener rebind budget.
        let mut deadline = None;
        loop {
            let error = match Box::pin(self.start(prepared)).await {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            if error.kind() != io::ErrorKind::AddrInUse {
                return Err(error);
            }
            let now = tokio::time::Instant::now();
            let retry_deadline = *deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
            if now >= retry_deadline {
                return Err(error);
            }
            self.quic_retirements.wait().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
fn resolve_server(
    dns: &mut DnsRegistry,
    config: &ResolvedConfig,
) -> Arc<dyn crate::resolver::Resolver> {
    let dns_ref = match config {
        ResolvedConfig::Server(server) => server.dns.as_ref(),
        ResolvedConfig::TunServer(tun) => tun.dns.as_ref(),
    };
    dns.get_for_server(dns_ref)
}

struct ShutdownResources<'a> {
    registries: &'a [&'a PreparedServers],
    network: Option<&'a mut crate::desktop::NetworkSession>,
    control: Option<&'a crate::control::runtime::ControlService>,
}

struct ShutdownEffects<'a>(std::marker::PhantomData<&'a ()>);

impl<'a> blazecore_application::runtime::Effects for ShutdownEffects<'a> {
    type Prepared = ShutdownResources<'a>;
    type Running = RunningServers;
    type Error = io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut ShutdownResources<'a>,
        running: &mut RunningServers,
    ) -> io::Result<()> {
        use blazecore_domain::runtime::Step;
        match step {
            Step::WithdrawReadiness => prepared.withdraw(),
            Step::StopClock => running.stop_clock().await,
            Step::DeactivateNetwork => prepared.deactivate().await?,
            Step::StopListeners => running.stop_listeners().await,
            Step::StopWireguard => {
                #[cfg(any(unix, windows))]
                running.wireguard.stop().await;
            }
            Step::DropReporting => {
                running.reporter = None;
                running.dns_snapshots = None;
            }
            Step::DropClock => running.ntp = None,
            _ => return Err(io::Error::other("unsupported process cleanup stage")),
        }
        Ok(())
    }
}
impl ShutdownResources<'_> {
    fn withdraw(&self) {
        if let Some(control) = self.control {
            control.runtime.withdraw_readiness();
        }
    }
    async fn deactivate(&mut self) -> io::Result<()> {
        if let Some(network) = &mut self.network {
            network.deactivate().await?;
        }
        Ok(())
    }
}
impl RunningServers {
    pub(super) async fn stop_clock(&mut self) {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
    }
}
impl<'a> blazecore_application::runtime::RegistryCleanup for ShutdownEffects<'a> {
    fn registry_count(&self, prepared: &ShutdownResources<'a>) -> usize {
        prepared.registries.len()
    }

    async fn close_registry(
        &mut self,
        index: usize,
        step: blazecore_domain::runtime::Step,
        prepared: &mut ShutdownResources<'a>,
    ) -> io::Result<()> {
        match step {
            blazecore_domain::runtime::Step::StopCertificates => {
                prepared.registries[index].certificates.stop().await
            }
            blazecore_domain::runtime::Step::Checkpoint => {
                prepared.registries[index].dns.shutdown_checkpoint().await?
            }
            _ => return Err(io::Error::other("unsupported registry cleanup stage")),
        }
        Ok(())
    }
}

fn finish_shutdown(
    report: blazecore_application::runtime::ProcessCleanupReport<io::Error>,
) -> io::Result<()> {
    let mut result = Ok(());
    for failure in report.workers {
        log::warn!("Final Fake DNS checkpoint failed: {}", failure.error);
        if result.is_ok() {
            result = Err(failure.error);
        }
    }
    match (report.network, result) {
        (None, result) => result,
        (Some(error), result) => Err(io::Error::other(format!(
            "network cleanup failed: {error}; worker cleanup: {result:?}"
        ))),
    }
}
