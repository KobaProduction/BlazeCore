use super::*;
use crate::packet_router::PortConfig;
impl Prepared {
    pub(crate) async fn new(
        validated: &ValidatedConfigs,
        ranges: &[ipnetwork::IpNetwork],
        transport: &ClientTransportFactory<'_>,
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))] resolver: Arc<
            dyn crate::resolver::Resolver,
        >,
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))] previous: Option<&Self>,
    ) -> io::Result<Option<Self>> {
        let Some(mut plan) = validated.packet_plan.clone() else {
            return Ok(None);
        };
        plan.exclude_synthetic(ranges)?;
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        {
            let providers =
                prepare_providers(&plan, validated, resolver, transport, previous).await?;
            Ok(Some(Self { plan, providers }))
        }
        #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
        {
            let _ = transport;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw IP tunnel provider is not built",
            ))
        }
    }
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn servers(&self) -> crate::wireguard::live::Directory {
        self.providers
            .iter()
            .filter_map(|(_, provider)| Some((provider.id().to_owned(), provider.server.clone()?)))
            .collect()
    }

    fn routes(&self) -> io::Result<Option<Arc<super::super::live::Routes>>> {
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        return super::super::live::Routes::initial(&self.plan, &self.providers);
        #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
        Ok(None)
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    fn provider(&self, name: &str) -> Option<&crate::wireguard::packet_provider::Prepared> {
        self.providers
            .iter()
            .map(|(_, p)| p)
            .find(|p| p.id() == name)
    }

    fn open_ports(&self, generation: &Arc<()>) -> io::Result<(Arc<Router>, Channels)> {
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let drops = Arc::new(AtomicU64::default());
        let routes = self.routes()?;
        let mut channels = Channels::new(&self.plan, &budget, &drops, generation)?;
        let core = Arc::new(Router {
            routes,
            plan: self.plan.clone(),
            egress: std::mem::take(&mut channels.egress),
            budget,
            drops,
            control: Mutex::new(ControlLimit::new()),
        });
        Ok((core, channels))
    }

    pub(crate) async fn start(&self) -> io::Result<Running> {
        let generation = Arc::new(());
        let (core, mut channels) = self.open_ports(&generation)?;
        let mut running = Running::new(core.clone(), generation, CancellationToken::new());
        running.spawn_ports(&core, std::mem::take(&mut channels.ingress));
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        self.start_providers(&mut running, &core, &mut channels)
            .await?;
        self.publish_outputs(channels.outputs);
        Ok(running)
    }
    fn publish_outputs(&self, outputs: Vec<Option<mpsc::Receiver<PacketBuffer>>>) {
        for (index, output) in outputs.into_iter().enumerate() {
            if let Some(output) = output
                && let Some(binding) = self.plan.ports[index].handle.0.lock().as_mut()
            {
                binding.output = Some(output);
            }
        }
    }

    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    async fn start_providers(
        &self,
        running: &mut Running,
        core: &Router,
        channels: &mut Channels,
    ) -> io::Result<()> {
        for (port, provider) in &self.providers {
            let attachment = channels.take(*port, core);
            let routing = core.routes.clone().map(|routes| (routes, *port));
            match provider
                .start(attachment, routing, running.cancel.clone())
                .await
            {
                Ok(provider) => running.providers.push(provider),
                Err(error) => {
                    running.stop().await;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
async fn prepare_providers(
    plan: &Plan,
    validated: &ValidatedConfigs,
    resolver: Arc<dyn crate::resolver::Resolver>,
    transport: &ClientTransportFactory<'_>,
    previous: Option<&Prepared>,
) -> io::Result<Vec<(Port, crate::wireguard::packet_provider::Prepared)>> {
    let mut providers = Vec::new();
    for &(port, device_index) in &plan.devices {
        let provider = crate::wireguard::packet_provider::Prepared::new(
            validated.wireguard_endpoints[device_index].clone(),
            resolver.clone(),
            transport,
            validated,
            &plan.ports[port.0].local,
            previous.and_then(|old| old.provider(&plan.ports[port.0].name)),
        )
        .await?;
        providers.push((port, provider));
    }
    // Reject incompatible overlays before stopping the current generation.
    // start() rebuilds against the latest snapshot after concurrent updates.
    if previous.is_some() {
        super::super::live::Routes::initial(plan, &providers)?;
    }
    Ok(providers)
}

impl Running {
    fn new(core: Arc<Router>, generation: Arc<()>, cancel: CancellationToken) -> Self {
        let handles = core
            .plan
            .ports
            .iter()
            .map(|port| port.handle.clone())
            .collect();
        Self {
            generation,
            cancel,
            tasks: JoinSet::new(),
            handles,
            core: Some(core),
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            providers: Vec::new(),
        }
    }
    fn spawn_ports(&mut self, core: &Arc<Router>, ingress: Vec<mpsc::Receiver<PacketBuffer>>) {
        for (index, mut incoming) in ingress.into_iter().enumerate() {
            let core = core.clone();
            let shutdown = self.cancel.clone();
            let handle = self.handles[index].clone();
            let generation = self.generation.clone();
            self.tasks.spawn(async move {
                loop {
                    tokio::select! { biased; _ = shutdown.cancelled() => break,
                        _packet = incoming.recv() => match _packet { Some(packet) => core.receive(Port(index), packet), None => break }, }
                    tokio::task::consume_budget().await;
                }
                handle.deactivate(&generation);
            });
        }
    }
}
#[derive(Default)]
struct Channels {
    ingress: Vec<mpsc::Receiver<PacketBuffer>>,
    egress: Vec<mpsc::Sender<PacketBuffer>>,
    inputs: Vec<mpsc::Sender<PacketBuffer>>,
    outputs: Vec<Option<mpsc::Receiver<PacketBuffer>>>,
}
impl Channels {
    fn new(
        plan: &Plan,
        budget: &Arc<Semaphore>,
        drops: &Arc<AtomicU64>,
        generation: &Arc<()>,
    ) -> io::Result<Self> {
        let mut channels = Self::default();
        for (index, config) in plan.ports.iter().enumerate() {
            if let Err(error) = channels.activate(config, budget, drops, generation) {
                for port in &plan.ports[..index] {
                    port.handle.deactivate(generation);
                }
                return Err(error);
            }
        }
        Ok(channels)
    }
    fn activate(
        &mut self,
        config: &PortConfig,
        budget: &Arc<Semaphore>,
        drops: &Arc<AtomicU64>,
        generation: &Arc<()>,
    ) -> io::Result<()> {
        log::debug!(
            "Preparing raw IP packet port {} with MTU {}",
            config.name,
            config.mtu
        );
        let (input, incoming) = mpsc::channel(QUEUE_PACKETS);
        let (outgoing, output) = mpsc::channel(QUEUE_PACKETS);
        config.handle.activate(Binding {
            generation: generation.clone(),
            input: input.clone(),
            output: None,
            budget: budget.clone(),
            drops: drops.clone(),
            wake: None,
        })?;
        self.inputs.push(input);
        self.ingress.push(incoming);
        self.egress.push(outgoing);
        self.outputs.push(Some(output));
        Ok(())
    }
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    fn take(&mut self, port: Port, core: &Router) -> Attachment {
        Attachment {
            input: self.inputs[port.0].clone(),
            output: self.outputs[port.0].take().unwrap(),
            drops: core.drops.clone(),
            budget: core.budget.clone(),
        }
    }
}
