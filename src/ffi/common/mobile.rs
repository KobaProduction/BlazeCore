use super::*;
use crate::tcp::tcp_server::{InternalInbounds, TcpListeners};
use blazecore_application::runtime;
use blazecore_domain::runtime::{Mode, Step};
mod setup;
#[cfg(target_os = "android")]
pub(super) use setup::prepare_config;
pub(super) use setup::{validate_candidate, validate_mobile_tun};
async fn start_ntp(
    config: Option<crate::config::NtpConfig>,
    shutdown: &mut oneshot::Receiver<()>,
    forbidden: Arc<[ipnetwork::IpNetwork]>,
    transport: &ClientTransportFactory<'_>,
) -> Option<crate::ntp::Running> {
    let prepared = crate::ntp::Prepared::new(config, None);
    tokio::select! {
        biased;
        _ = shutdown => None,
        _running = prepared.start(transport, forbidden) => Some(_running),
    }
}

async fn start_listeners(
    configs: Vec<crate::config::ResolvedServerConfig>,
    dns: &mut crate::dns::DnsRegistry,
    tasks: &mut ServerTasks,
    transport: &ClientTransportFactory<'_>,
    security: &ServerSecurity,
) -> std::io::Result<()> {
    let mut internal = InternalInbounds::prepare(configs.iter(), dns);
    for config in configs
        .into_iter()
        .filter(|server| !InternalInbounds::is_child(server))
    {
        let resolver = dns.get_for_server(config.dns.as_ref());
        let handles = start_servers_with_listeners(
            ResolvedConfig::Server(config),
            resolver,
            &mut TcpListeners::default(),
            transport,
            security,
            &mut internal,
        )
        .await?;
        tasks.0.extend(handles);
    }
    Ok(())
}
struct MobilePrepared {
    runtime: MobileResources,
    ntp: Option<crate::config::NtpConfig>,
    catalog: Option<crate::control::catalog::Catalog>,
    servers: Vec<crate::config::ResolvedServerConfig>,
}

impl MobileRunning {
    fn new(dns: &DnsRegistry) -> Self {
        let snapshots = Some(dns.snapshot_task());
        Self {
            ntp: None,
            servers: ServerTasks(Vec::new()),
            snapshots,
            #[cfg(unix)]
            wireguard: crate::wireguard::Running::default(),
        }
    }
}
struct MobileEffects<'a> {
    egress: &'a EgressSockets,
    shutdown: Option<&'a mut oneshot::Receiver<()>>,
    selection: &'a crate::ffi::selection::SessionSelection,
}
impl blazecore_application::runtime::Effects for MobileEffects<'_> {
    type Prepared = MobilePrepared;
    type Running = MobileRunning;
    type Error = std::io::Error;

    async fn perform(
        &mut self,
        step: blazecore_domain::runtime::Step,
        prepared: &mut MobilePrepared,
        running: &mut MobileRunning,
    ) -> std::io::Result<()> {
        match step {
            Step::Publish => self.publish(prepared)?,
            Step::StartClock => self.clock(prepared, running).await?,
            Step::StartWireguard => start_wireguard(&mut prepared.runtime, running).await?,
            Step::StartListeners => self.listen(prepared, running).await?,
            Step::StartCertificates => prepared.runtime.certificates.start().await,
            _ => stop(step, &mut prepared.runtime, running).await?,
        }
        Ok(())
    }
}
impl<'a> MobileEffects<'a> {
    fn new(
        egress: &'a EgressSockets,
        selection: &'a Selection,
        shutdown: Option<&'a mut oneshot::Receiver<()>>,
    ) -> Self {
        Self {
            egress,
            shutdown,
            selection,
        }
    }
    fn publish(&self, prepared: &mut MobilePrepared) -> io::Result<()> {
        let runtime = &mut prepared.runtime;
        let transport = ClientTransportFactory::new(
            &runtime.resources,
            MOBILE_WORKERS,
            runtime.security.clock(),
            self.egress,
        );
        let probes = crate::control::probes::ProbeState::for_workers(
            runtime.dns.get_for_probes(),
            runtime.dns.forbidden_ranges().to_vec(),
            &transport,
        );
        self.selection
            .publish_with(prepared.catalog.take(), Some(probes), || ())?;
        Ok(())
    }
    async fn clock(
        &mut self,
        prepared: &mut MobilePrepared,
        running: &mut MobileRunning,
    ) -> io::Result<()> {
        let runtime = &mut prepared.runtime;
        let transport = ClientTransportFactory::new(
            &runtime.resources,
            MOBILE_WORKERS,
            runtime.security.clock(),
            self.egress,
        );
        running.ntp = start_ntp(
            prepared.ntp.take(),
            self.shutdown
                .as_mut()
                .ok_or_else(|| std::io::Error::other("missing startup cancellation"))?,
            runtime.dns.forbidden_ranges().to_vec().into(),
            &transport,
        )
        .await;
        check_clock(running)
    }
    async fn listen(
        &self,
        prepared: &mut MobilePrepared,
        running: &mut MobileRunning,
    ) -> io::Result<()> {
        let runtime = &mut prepared.runtime;
        let transport = ClientTransportFactory::new(
            &runtime.resources,
            MOBILE_WORKERS,
            runtime.security.clock(),
            self.egress,
        );
        start_listeners(
            std::mem::take(&mut prepared.servers),
            &mut runtime.dns,
            &mut running.servers,
            &transport.with_routes(runtime.routes.clone()),
            &runtime.security,
        )
        .await
    }
}
async fn start_wireguard(
    runtime: &mut MobileResources,
    running: &mut MobileRunning,
) -> io::Result<()> {
    #[cfg(all(unix, any(feature = "wireguard", feature = "amneziawg")))]
    runtime.wireguard.attach_routes(&runtime.routes);
    #[cfg(unix)]
    runtime
        .wireguard
        .start(&mut runtime.dns, &mut running.wireguard)
        .await?;
    Ok(())
}
async fn stop(
    step: Step,
    runtime: &mut MobileResources,
    running: &mut MobileRunning,
) -> io::Result<()> {
    match step {
        Step::StopClock => {
            if let Some(ntp) = &mut running.ntp {
                ntp.stop().await;
            }
        }
        Step::StopListeners => running.servers.stop().await,
        Step::StopCertificates => runtime.certificates.shutdown().await,
        Step::StopWireguard => {
            #[cfg(unix)]
            running.wireguard.stop().await;
        }
        Step::DropReporting => running.snapshots = None,
        Step::Checkpoint => runtime.dns.shutdown_checkpoint().await?,
        _ => return Err(std::io::Error::other("unsupported mobile lifecycle stage")),
    }
    Ok(())
}
struct MobileSession {
    live: live::Session,
    prepared: MobilePrepared,
    running: MobileRunning,
    tun_config: crate::config::ResolvedTunConfig,
    egress: EgressSockets,
}
pub(super) struct Security {
    pub(super) security: ServerSecurity,
    pub(super) runtime_scope: Arc<crate::resources::ResourceScope>,
    pub(super) egress: EgressSockets,
}
pub(super) async fn run_with_security<'a>(
    config_json: impl Into<Cow<'a, str>>,
    mut shutdown_rx: oneshot::Receiver<()>,
    source: TunnelSource,
    selection: Arc<crate::ffi::selection::SessionSelection>,
    context: Security,
) -> io::Result<()> {
    let attached_tun = !matches!(&source, TunnelSource::ConfiguredFd);
    let mut session = setup::prepare_runtime(config_json.into(), attached_tun, context).await?;
    let mut effects = MobileEffects::new(&session.egress, &selection, Some(&mut shutdown_rx));
    if !start(&mut effects, &mut session.prepared, &mut session.running).await? {
        return Ok(());
    }
    session.run(source, shutdown_rx, &selection).await
}
async fn start(
    effects: &mut MobileEffects<'_>,
    prepared: &mut MobilePrepared,
    running: &mut MobileRunning,
) -> io::Result<bool> {
    runtime::before_workers(Mode::Mobile, effects, prepared, running)
        .await
        .map_err(|failure| failure.error)?;
    if let Err(failure) = runtime::start_workers(Mode::Mobile, effects, prepared, running).await {
        if startup_cancelled(&failure) {
            return Ok(false);
        }
        cleanup(effects, prepared, running).await;
        return Err(failure.error);
    }
    runtime::after_mobile_workers(effects, prepared, running)
        .await
        .map_err(|failure| failure.error)?;
    Ok(true)
}
async fn cleanup(
    effects: &mut MobileEffects<'_>,
    prepared: &mut MobilePrepared,
    running: &mut MobileRunning,
) {
    for cleanup in runtime::cleanup_failed_start(effects, prepared, running).await {
        log::warn!(
            "Startup cleanup failed at {:?}: {}",
            cleanup.step,
            cleanup.error
        );
    }
}

fn check_clock(running: &MobileRunning) -> io::Result<()> {
    if running.ntp.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "startup cancelled",
        ));
    }
    Ok(())
}
type Selection = crate::ffi::selection::SessionSelection;
impl MobileSession {
    fn new(
        live: live::Session,
        prepared: MobilePrepared,
        running: MobileRunning,
        tun_config: crate::config::ResolvedTunConfig,
        egress: EgressSockets,
    ) -> Self {
        Self {
            live,
            prepared,
            running,
            tun_config,
            egress,
        }
    }
    async fn run(
        mut self,
        source: TunnelSource,
        shutdown_rx: oneshot::Receiver<()>,
        selection: &Selection,
    ) -> io::Result<()> {
        let mut effects = MobileEffects::new(&self.egress, selection, None);
        let result = tunnel(
            &mut self.live,
            &mut self.prepared.runtime,
            &mut self.running,
            &effects,
            (source, self.tun_config, shutdown_rx),
        )
        .await;
        let failures =
            runtime::shutdown_mobile(&mut effects, &mut self.prepared, &mut self.running).await;
        failures
            .into_iter()
            .last()
            .map_or(result, |failure| Err(failure.error))
    }
}
type Tunnel = (
    TunnelSource,
    crate::config::ResolvedTunConfig,
    oneshot::Receiver<()>,
);
async fn tunnel(
    live: &mut live::Session,
    runtime: &mut MobileResources,
    running: &mut MobileRunning,
    effects: &MobileEffects<'_>,
    (source, tun_config, shutdown_rx): Tunnel,
) -> io::Result<()> {
    let resolver = runtime.dns.get_for_server(tun_config.dns.as_ref());
    let resources = runtime.resources.clone();
    let clock = runtime.security.clock().clone();
    let factory = ClientTransportFactory::new(&resources, MOBILE_WORKERS, &clock, effects.egress);
    let ingress = ClientTransportFactory::new(&resources, MOBILE_WORKERS, &clock, effects.egress)
        .with_routes(live.routes.clone());
    let tunnel = source.run(tun_config, shutdown_rx, resolver, &ingress);
    let active = live::Active {
        runtime,
        running,
        selection: effects.selection,
        factory: &factory,
    };
    live.serve(tunnel, active).await
}
