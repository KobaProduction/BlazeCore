use super::*;
use crate::{
    ip_stack::driver::AcceptedTcp,
    resources::{Budget, PacketResourceLimits, ResourceScope},
    routing::packet_udp::PacketUdpManager,
};

pub(super) struct Inbound {
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: PacketResourceLimits,
    resources: Arc<ResourceScope>,
}
impl PreparedEndpoint {
    pub(super) fn inbound(
        &self,
        dns: &mut DnsRegistry,
        limits: PacketResourceLimits,
    ) -> stdio::Result<Option<Inbound>> {
        let config = &self.config;
        let Some(inbound) = &config.inbound else {
            return Ok(None);
        };
        let resolver = dns.get_for_server(inbound.dns.as_ref());
        use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers as select_clients;
        let rules = inbound.rules.clone().into_vec();
        let mut selector =
            select_clients(rules, resolver.clone(), &self.transport())?.with_sniff(inbound.sniff);
        selector.live_route = self
            .routes
            .as_ref()
            .map(|routes| routes.route(inbound.name.as_deref().unwrap_or(&config.id)));
        Ok(Some(Inbound {
            selector: Arc::new(selector),
            resolver,
            limits,
            resources: self.resources.clone(),
        }))
    }
}

impl Inbound {
    fn udp(&self, stack: &mut PacketStack, flow_tasks: &TaskTracker) -> PacketUdpManager {
        let udp = stack.udp.take().unwrap();
        let (reader, writer) = crate::routing::packet_udp::UdpHandler::new(
            udp,
            stack.replies.clone(),
            stack.handle.wake.clone(),
        )
        .split();
        crate::routing::packet_udp::PacketUdpManager::new(
            reader,
            writer,
            crate::routing::PacketRoute::new(self.selector.clone(), self.resolver.clone()),
            self.limits.clone(),
            flow_tasks.clone(),
        )
    }
    pub(super) fn spawn(
        self,
        tasks: &mut JoinSet<()>,
        stack: &mut PacketStack,
        flow_tasks: &TaskTracker,
    ) -> Arc<Budget> {
        let manager = self.udp(stack, flow_tasks);
        let udp_count = manager.destination_counter();
        tasks.spawn(async move {
            if let Err(error) = manager.run().await {
                log::warn!("WireGuard UDP forwarding stopped: {error}");
            }
        });
        let tcp = stack.tcp.take().unwrap();
        tasks.spawn(self.listen(tcp, flow_tasks.clone()));
        udp_count
    }

    async fn listen(
        self,
        mut tcp: tokio::sync::mpsc::Receiver<AcceptedTcp>,
        flow_tasks: TaskTracker,
    ) {
        let mut flows = JoinSet::new();
        loop {
            let connection = tokio::select! {
                _received = tcp.recv() => match _received {
                    Some(connection) => connection,
                    None => break,
                },
                _ = flows.join_next(), if !flows.is_empty() => continue,
            };
            let selector = self.selector.clone();
            let resolver = self.resolver.clone();
            let resources = self.resources.clone();
            flows
                .spawn(flow_tasks.track_future(forward(connection, selector, resolver, resources)));
        }
    }
}

async fn forward(
    connection: AcceptedTcp,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
) {
    log::debug!(
        "WireGuard TCP {} -> {}",
        connection.source,
        connection.target
    );
    let target = NetLocation::from_ip_addr(connection.target.ip(), connection.target.port());
    let task = crate::routing::packet_tcp::handle_tcp_connection(
        connection.connection,
        target,
        crate::routing::PacketRoute::new(selector, resolver),
        Some(connection.source),
        &resources,
    );
    // Keep the large routing future out of the cancellation select's stack frame.
    crate::wireguard::with_peer(connection.peer, Box::pin(task)).await;
}
