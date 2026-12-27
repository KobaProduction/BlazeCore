use super::*;
type ManagedEgress = (
    crate::socket_util::EgressSockets,
    Arc<dyn crate::resolver::Resolver>,
);

struct Preparation {
    journal: Journal,
    record: Record,
    handle: Handle,
    nft: String,
    resolved: Option<resolved::Resolved>,
    egress: crate::socket_util::EgressSockets,
    bootstrap: Arc<dyn crate::resolver::Resolver>,
    events: NetworkEvents,
    underlay: Arc<underlay::Monitor>,
}

impl Session {
    #[cfg(test)]
    pub(crate) async fn prepare(
        spec: Spec,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Self> {
        let clock = Arc::default();
        let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        Self::prepare_scoped(spec, &factory).await
    }

    pub(crate) async fn prepare_scoped(
        spec: Spec,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        let journal = Journal::lock()?;
        let nft = command::executable("nft")?;
        let underlay = Arc::new(underlay::Monitor::default());
        let events = Self::watch_network(factory, underlay.clone())?;
        let handle = Self::prepare_routes(&events, &nft, &journal, &spec).await?;
        let resolved = Self::resolve_dns(&journal, &spec).await;
        let (egress, bootstrap) = Self::managed_egress(&spec, factory)?;
        Ok(Self::prepared(Preparation {
            record: Self::record(spec, &journal)?,
            journal,
            handle,
            nft,
            resolved,
            egress,
            bootstrap,
            events,
            underlay,
        }))
    }
    async fn prepare_routes(
        events: &NetworkEvents,
        nft: &str,
        journal: &Journal,
        spec: &Spec,
    ) -> io::Result<Handle> {
        let handle = events.handle().clone();
        if let Some(record) = journal.load()? {
            recover(&handle, nft, journal, &record).await?;
        }
        routes::preflight(&handle, spec).await?;
        Ok(handle)
    }
    fn watch_network(
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        monitor: Arc<underlay::Monitor>,
    ) -> io::Result<NetworkEvents> {
        NetworkEvents::with_listener(
            factory.resources().network_revision().clone(),
            move |event| {
                monitor.event(event);
            },
        )
    }
    async fn resolve_dns(journal: &Journal, spec: &Spec) -> Option<resolved::Resolved> {
        if spec.auto_dns {
            match resolved::Resolved::preflight(journal.lease()).await {
                Ok(resolved) => Some(resolved),
                Err(error) => {
                    log::warn!(
                        "Automatic DNS unavailable; leaving DNS externally managed: {error}"
                    );
                    None
                }
            }
        } else {
            None
        }
    }
    fn managed_egress(
        spec: &Spec,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<ManagedEgress> {
        let policy = crate::socket_policy::LinuxSocketPolicy::new(
            spec.name.clone(),
            spec.linux.bypass_mark,
            spec.linux.mark_mask,
            spec.addresses.clone(),
            spec.bootstrap_dns.clone(),
        )?;
        let egress = crate::socket_util::EgressSockets::ManagedLinux(policy.clone());
        let managed = crate::tcp::chain_builder::ClientTransportFactory::new(
            factory.resources(),
            factory.workers(),
            factory.clock(),
            &egress,
        );
        let bootstrap = crate::dns::controlled_bootstrap_for(&spec.bootstrap_dns, &managed)?;
        policy.set_bootstrap(&bootstrap)?;
        Ok((egress, bootstrap))
    }
    fn record(spec: Spec, journal: &Journal) -> io::Result<Record> {
        let mut token = [0u8; 16];
        SystemRandom::new()
            .fill(&mut token)
            .map_err(|_| io::Error::other("failed to generate network ownership token"))?;
        let token = token.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Record {
            version: 1,
            namespace: journal.namespace.clone(),
            token,
            spec,
            ifindex: None,
            dns_pending: false,
            firewall_pending: false,
        })
    }
    fn prepared(
        Preparation {
            journal,
            record,
            handle,
            nft,
            resolved,
            egress,
            bootstrap,
            events,
            underlay,
        }: Preparation,
    ) -> Self {
        Self {
            journal,
            record,
            handle,
            nft,
            resolved,
            ingress: None,
            redirect_ports: [None, None],
            on_link: Vec::new(),
            active: false,
            started: false,
            egress,
            _bootstrap: bootstrap,
            events,
            underlay,
            reconnect: tokio::sync::watch::Sender::new((false, 0)),
            reconcile_after: tokio::time::Instant::now(),
        }
    }
}
