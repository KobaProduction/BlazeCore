use super::inbound::Inbound;
use super::*;
use crate::resources::Budget;
use crate::wireguard::{
    peer::OuterUdp,
    peer_refresh::{PeerRefresh, next_updates},
};
use tokio::sync::oneshot;

struct EndpointTask {
    name: String,
    stack: PacketStack,
    connector: Arc<Connector>,
    device: backend::Backend,
    commands: Option<tokio::sync::mpsc::Receiver<live::Command>>,
    refresh: Option<PeerRefresh>,
    released: oneshot::Receiver<()>,
}
fn ip_pair(stack: &mut PacketStack, config: &WireguardDeviceConfig) -> backend::IpPair {
    backend::IpPair {
        sink: io::IpSink {
            sender: stack.input.clone(),
            wake: Some(stack.handle.wake.clone()),
            mtu: config.mtu,
            drops: stack.drops.clone(),
            budget: None,
        },
        source: io::IpSource {
            receiver: stack.output.take().unwrap(),
            #[cfg(feature = "wireguard")]
            mtu: config.mtu,
        },
    }
}

impl PreparedEndpoint {
    pub(super) async fn start(&self, dns: &mut DnsRegistry) -> stdio::Result<EndpointRuntime> {
        let config = &self.config;
        let limits = config.limits();
        let inbound = self.inbound(dns, limits.clone())?;
        let stack = PacketStack::new(
            self.connector.addresses.clone(),
            config.mtu,
            inbound.is_some(),
            limits,
        )?;
        let endpoint = self.activate(stack).await?;
        let cancel = CancellationToken::new();
        let task = tokio::spawn(endpoint.run(inbound, cancel.clone()));
        Ok(EndpointRuntime {
            bound: config.inbound.is_some() || config.listen.is_some(),
            connector: self.connector.clone(),
            cancel,
            task,
        })
    }
    fn restored_peers(&self) -> stdio::Result<Option<Vec<PreparedPeer>>> {
        self.connector
            .server
            .as_ref()
            .map(|server| server.current().prepared())
            .transpose()
    }

    fn open(&self, stack: &PacketStack) -> stdio::Result<(OuterUdp, ActiveEndpoint)> {
        let config = &self.config;
        // Rebuilding after preflight gives each start fresh pool indices and handler lifetimes.
        let outer_chain = self.build_outer_chain()?;
        let restored = self.restored_peers()?;
        let outer = OuterRoute {
            config,
            peers: restored.as_deref().unwrap_or(&self.peers),
        }
        .open(
            outer_chain.clone(),
            self.outer_resolver.clone(),
            &self.transport(),
            stack.drops.clone(),
        )?;
        let active = ActiveEndpoint {
            handle: stack.handle.clone(),
            carrier: outer_chain,
        };
        Ok((outer, active))
    }
    async fn activate(&self, mut stack: PacketStack) -> stdio::Result<EndpointTask> {
        let config = &self.config;
        let (outer, active) = self.open(&stack)?;
        let ip = ip_pair(&mut stack, config);
        let provider = self.backend.provider;
        let device =
            backend::Backend::start(provider, config, outer.peers, outer.factory, ip).await?;
        *self.connector.active.lock() = Some(active);
        Ok(EndpointTask {
            name: config.id.clone(),
            stack,
            connector: self.connector.clone(),
            device,
            commands: self.connector.server.as_ref().map(|server| server.bind()),
            refresh: outer.refresh,
            released: outer.released,
        })
    }
}

impl EndpointTask {
    async fn run(mut self, inbound: Option<Inbound>, shutdown: CancellationToken) {
        let mut tasks = JoinSet::new();
        let flow_tasks = TaskTracker::new();
        let count =
            inbound.map(|incoming| incoming.spawn(&mut tasks, &mut self.stack, &flow_tasks));
        let failed = self.monitor(shutdown, &mut tasks, count).await;
        *self.connector.active.lock() = None;
        if failed {
            log::error!(
                "WireGuard endpoint {} stopped unexpectedly; routes remain closed",
                self.name
            );
        }
        tasks.shutdown().await;
        flow_tasks.close();
        flow_tasks.wait().await;
        self.stop().await;
    }

    async fn execute(&mut self, command: live::Command) {
        if let Some(server) = &self.connector.server {
            server.execute(&mut self.device, command).await;
        }
    }

    async fn monitor(
        &mut self,
        shutdown: CancellationToken,
        tasks: &mut JoinSet<()>,
        count: Option<Arc<Budget>>,
    ) -> bool {
        let mut report = tokio::time::interval(std::time::Duration::from_secs(60));
        report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return false,
                _ = self.device.wait() => return true,
                Some(command) = live::receive(&mut self.commands) => self.execute(command).await,
                _ = &mut self.stack.done => return true,
                _ = tasks.join_next(), if !tasks.is_empty() => return true,
                updates = next_updates(&mut self.refresh) => {
                    if let Err(error) = self.device.update_endpoints(updates).await {
                        log::error!("WireGuard endpoint {} could not update peer addresses: {error}", self.name);
                        return true;
                    }
                }
                _ = report.tick() => self.report(count.as_deref()).await,
            }
        }
    }
    async fn report(&mut self, count: Option<&Budget>) {
        let name = &self.name;
        let stack = &self.stack;
        log::info!(
            "WireGuard endpoint {name} tcp_flows={} outbound_udp_flows={} inbound_udp_destinations={} packet_drops={}",
            stack.counts.tcp.load(Ordering::Relaxed),
            stack.counts.outbound_udp.load(Ordering::Relaxed),
            count.map_or(0, |count| count.snapshot().active),
            stack.drops.load(Ordering::Relaxed),
        );
        self.device.report(name).await;
    }
    async fn stop(self) {
        let name = &self.name;
        self.device.stop().await;
        // Destruction of the transport workers releases the bind.
        let _ = self.released.await;
        log::info!(
            "WireGuard endpoint {name} stopped; packet drops={}",
            self.stack.drops.load(Ordering::Relaxed)
        );
    }
}
