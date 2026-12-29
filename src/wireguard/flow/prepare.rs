use super::*;

fn flow_endpoints(validated: &ValidatedConfigs) -> impl Iterator<Item = &WireguardDeviceConfig> {
    validated
        .wireguard_endpoints
        .iter()
        .filter(|device| device.traffic == WireguardTraffic::TcpUdp)
}

type Connectors = HashMap<String, Arc<Connector>>;
struct Pending {
    peers: Vec<PreparedPeer>,
    connector: Arc<Connector>,
    backend: WireguardBackendPlan,
}

impl Pending {
    async fn resolve(
        config: &WireguardDeviceConfig,
        backend: WireguardBackendPlan,
        resolver: &Arc<dyn Resolver>,
        previous: Option<&Prepared>,
        managed: Option<&Arc<crate::traffic::Registry>>,
    ) -> stdio::Result<Self> {
        let mut peers = Vec::new();
        for peer_config in &config.peers {
            peers.push(PreparedPeer::resolve(config, peer_config, resolver).await?);
        }
        let connector = make_connector(config, &peers, previous, managed)?;
        Ok(Self {
            peers,
            connector,
            backend,
        })
    }

    fn prepare(
        self,
        config: &WireguardDeviceConfig,
        limits: crate::config::GlobalLimits,
        resolver: &Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
    ) -> stdio::Result<PreparedEndpoint> {
        let Self {
            peers,
            connector,
            backend,
        } = self;
        let endpoint = PreparedEndpoint {
            routes: None,
            config: config.clone(),
            backend,
            peers,
            connector,
            global_limits: limits,
            workers: transport.workers(),
            clock: transport.clock().clone(),
            egress: transport.egress().clone(),
            outer_resolver: resolver.clone(),
            resources: transport.resources().clone(),
        };
        endpoint.build_outer_chain()?;
        Ok(endpoint)
    }
}

fn local_addresses(config: &WireguardDeviceConfig) -> stdio::Result<Vec<IpAddr>> {
    config
        .addresses
        .iter()
        .map(|address| {
            address
                .parse::<IpNetwork>()
                .map(|network| network.ip())
                .map_err(stdio::Error::other)
        })
        .collect::<stdio::Result<_>>()
}
fn make_connector(
    config: &WireguardDeviceConfig,
    peers: &[PreparedPeer],
    previous: Option<&Prepared>,
    managed: Option<&Arc<crate::traffic::Registry>>,
) -> stdio::Result<Arc<Connector>> {
    let addresses = local_addresses(config)?;
    if let Some(connector) = previous.and_then(|previous| previous.reusable_connector(config)) {
        return Ok(connector);
    }
    let routes = peers
        .iter()
        .flat_map(|peer| peer.config.allowed_ips.iter().copied())
        .collect();
    Ok(Arc::new(Connector {
        server: managed
            .and_then(|registry| Server::new(config, peers, &addresses, registry.clone())),
        name: config.id.clone(),
        active: Mutex::new(None),
        addresses,
        routes,
    }))
}

async fn resolve_endpoints(
    validated: &ValidatedConfigs,
    resolver: &Arc<dyn Resolver>,
    previous: Option<&Prepared>,
    managed: Option<&Arc<crate::traffic::Registry>>,
) -> stdio::Result<(Vec<Pending>, Connectors)> {
    let plans = flow_endpoints(validated)
        .map(WireguardDeviceConfig::prepare_backend)
        .collect::<stdio::Result<Vec<_>>>()?;
    let mut pending = Vec::new();
    let mut connectors = HashMap::new();
    for (index, (config, backend)) in flow_endpoints(validated).zip(plans).enumerate() {
        report_backend_fallback(index, config, backend);
        let endpoint = Pending::resolve(config, backend, resolver, previous, managed).await?;
        connectors.insert(config.id.clone(), endpoint.connector.clone());
        pending.push(endpoint);
    }
    Ok((pending, connectors))
}

fn probe_connector(connectors: &Connectors, id: &str) -> Arc<Connector> {
    // Probe pools include unselected leaves. Defer errors for those leaves until dial.
    connectors.get(id).cloned().unwrap_or_else(|| {
        Arc::new(Connector {
            server: None,
            name: id.to_owned(),
            active: Mutex::new(None),
            addresses: Vec::new(),
            routes: Vec::new(),
        })
    })
}

fn bind_catalog(validated: &mut ValidatedConfigs, connectors: &Connectors) -> stdio::Result<()> {
    let Some(catalog) = &mut validated.catalog else {
        return Ok(());
    };
    for node in catalog.nodes.values_mut() {
        let crate::control::catalog::CatalogNode::Leaf(client) = node else {
            continue;
        };
        crate::config::resolved_visit::visit_client(client, &mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(reference) = &mut client.protocol {
                reference.connector = Some(probe_connector(connectors, &reference.endpoint_id));
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn bind_clients(validated: &mut ValidatedConfigs, connectors: &Connectors) -> stdio::Result<()> {
    validated.visit_clients(&mut |client| {
        if let ResolvedClientProxyConfig::Wireguard(reference) = &mut client.protocol {
            reference.connector = Some(
                connectors
                    .get(&reference.endpoint_id)
                    .ok_or_else(|| stdio::Error::other("unknown WireGuard endpoint"))?
                    .clone(),
            );
        }
        Ok(())
    })?;
    bind_catalog(validated, connectors)
}

// Endpoint chains share the prepared handles used by ordinary listeners and DNS.
fn prepare_chains(
    pending: Vec<Pending>,
    validated: &ValidatedConfigs,
    resolver: &Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> stdio::Result<Vec<PreparedEndpoint>> {
    pending
        .into_iter()
        .zip(flow_endpoints(validated))
        .map(|(endpoint, config)| {
            endpoint.prepare(config, validated.global_limits, resolver, transport)
        })
        .collect()
}

impl Prepared {
    pub(in crate::wireguard) async fn prepare_endpoints(
        validated: &mut ValidatedConfigs,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        previous: Option<&Self>,
    ) -> stdio::Result<Self> {
        let managed = !transport.egress().requires_protection()
            && validated
                .control
                .listeners
                .iter()
                .any(|listener| listener.management_api);
        let managed = managed.then(|| &transport.resources().inbound_access().traffic);
        let (pending, connectors) =
            resolve_endpoints(validated, &resolver, previous, managed).await?;
        bind_clients(validated, &connectors)?;
        let endpoints = prepare_chains(pending, validated, &resolver, transport)?;
        let echo_probes = echo_probe::prepare(validated, &connectors)?;
        Ok(Self {
            endpoints,
            echo_probes,
            packet: None,
        })
    }
}
