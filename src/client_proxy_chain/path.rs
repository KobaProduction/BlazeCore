use super::*;
use crate::async_stream::AsyncStream;

impl SelectedPath {
    pub(super) fn num_hops(&self) -> usize {
        self.capabilities.hops
    }

    pub(super) fn supports_udp(&self) -> bool {
        self.capabilities.udp
    }

    pub(super) fn is_direct_only(&self) -> bool {
        self.capabilities.direct_only
    }

    fn needs_carrier_dialer(&self) -> bool {
        matches!(self.initial.as_ref(), InitialHopEntry::Proxy { proxy, .. } if proxy.needs_carrier_dialer())
            || self
                .subsequent
                .iter()
                .any(|proxy| proxy.needs_carrier_dialer())
    }

    pub(super) fn selected_route(&self, resolver: &Arc<dyn Resolver>) -> SelectedRoute {
        SelectedRoute {
            socket: self.initial.socket().clone(),
            initial: Some(self.initial.clone()),
            subsequent: self.subsequent.clone(),
            resolver: resolver.clone(),
            pinned_proxies: None,
        }
    }

    pub(super) fn touch_automatic(&self, failed: bool) {
        for origin in self.origins.iter().flatten() {
            for (group, _) in &origin.path {
                origin.selection.automatic.touch(group, failed);
            }
        }
    }

    pub(super) async fn with_route_activity<T: load::RetainLoad>(
        &self,
        connect: impl Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        self.touch_automatic(false);
        self.initial.socket().record_demand();
        let result = match self.initial.socket().network_revision() {
            Some(network) => network.while_current(network.checkpoint(), connect).await?,
            None => connect.await,
        };
        if let Err(error) = &result
            && crate::control::url_test::remote_failure(error)
        {
            self.touch_automatic(true);
        }
        result.map(|stream| stream.retain_load(&self.loads))
    }

    pub(super) fn manual_origins(&self) -> Vec<MemberOrigin> {
        self.origins
            .iter()
            .flatten()
            .filter(|origin| {
                origin
                    .path
                    .iter()
                    .any(|(name, _)| origin.selection.definitions().contains_key(name))
            })
            .cloned()
            .collect()
    }

    pub(super) fn route_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for (origin, &shared_groups) in self.origins.iter().zip(&self.shared_groups).rev() {
            if let Some(origin) = origin {
                names.extend(origin.chains(shared_groups));
            }
        }
        names
    }

    #[cfg(test)]
    pub(super) fn origin(&self, hop: usize) -> Option<&MemberOrigin> {
        self.origins.get(hop)?.as_ref()
    }

    pub(super) async fn connect_tcp(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let target = target::constrain_route(target, resolver, self.is_direct_only()).await?;
        let resolver = &self.destination_dns(resolver);
        if self.needs_carrier_dialer() {
            return self.selected_route(resolver).connect(target).await;
        }
        debug!(
            "Chain TCP connect: 1 initial + {} subsequent hop(s) -> {}",
            self.subsequent.len(),
            target.location()
        );
        let result = self.connect_hops(&target, resolver).await?;
        debug!(
            "Chain TCP complete: {} total hop(s) to {}",
            self.num_hops(),
            target.location()
        );
        Ok(result)
    }
    async fn connect_hops(
        &self,
        target: &ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let first_target = self.target(0, target);
        let mut result = self.connect_initial_tcp(first_target, resolver).await?;
        for index in 0..self.subsequent.len() {
            result = self
                .advance_tcp(index, result.client_stream, target, resolver)
                .await?;
        }
        Ok(result)
    }
    fn target(&self, index: usize, target: &ResolvedLocation) -> ResolvedLocation {
        self.subsequent
            .get(index)
            .map(|p| p.proxy_location().into())
            .unwrap_or_else(|| target.clone())
    }
    async fn advance_tcp(
        &self,
        index: usize,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let proxy = &self.subsequent[index];
        let next = self.target(index + 1, target);
        let dns = self.hop_dns(index + 1, resolver);
        let next = target::stream_target(proxy.as_ref(), next, &dns).await?;
        debug!(
            "Subsequent hop {}/{}: {} -> {}",
            index + 1,
            self.subsequent.len(),
            proxy.proxy_location(),
            next.location()
        );
        let result = proxy.setup_tcp_stream(stream, &next).await?;
        self.validate_intermediate(index, &result)?;
        Ok(result)
    }
    fn validate_intermediate(
        &self,
        index: usize,
        result: &TcpClientSetupResult,
    ) -> std::io::Result<()> {
        if let Some(data) = &result.early_data
            && index + 1 < self.subsequent.len()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Unexpected early data ({} bytes) from intermediate hop {}",
                    data.len(),
                    index + 1
                ),
            ));
        }
        Ok(())
    }
    pub(super) async fn connect_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        strategy: Option<UdpProfiles>,
        original: Option<&NetLocation>,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let target = target::constrain_route(target, resolver, self.is_direct_only()).await?;
        let resolver = &self.destination_dns(resolver);
        let target = self.datagram_target(resolver, target, original).await?;
        if let Some(strategy) = strategy {
            return self.connect_profiled_udp(resolver, target, strategy).await;
        }
        if self.needs_carrier_dialer() {
            return self.connect_carrier_udp(resolver, target).await;
        }
        self.connect_chained_udp(resolver, target).await
    }

    async fn connect_chained_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let Some((final_proxy, intermediate)) = self.subsequent.split_last() else {
            return self.connect_single_udp(resolver, target).await;
        };
        self.log_udp_chain(target.location());
        let first = intermediate.first().unwrap_or(final_proxy);
        let stream = self.udp_stream(resolver, first.proxy_location()).await?;
        debug!(
            "Chain UDP final hop: {} (UDP)",
            final_proxy.proxy_location()
        );
        final_proxy.setup_udp_bidirectional(stream, target).await
    }
    async fn connect_profiled_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        strategy: UdpProfiles,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if let InitialHopEntry::Direct(socket) = self.initial.as_ref()
            && self.subsequent.is_empty()
        {
            return socket
                .connect_udp_peer_only(resolver, target, defers_udp_socket(strategy))
                .await;
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the selected anti_dpi UDP profile requires one Direct hop",
        ))
    }
    async fn udp_stream(
        &self,
        resolver: &Arc<dyn Resolver>,
        first: &NetLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        let initial = self.connect_initial_tcp(first.into(), resolver).await?;
        let mut stream = initial.client_stream;
        for (index, pair) in self.subsequent.windows(2).enumerate() {
            let proxy = &pair[0];
            let next = pair[1].proxy_location().into();
            let dns = target::bootstrap(resolver);
            let next = target::stream_target(proxy.as_ref(), next, &dns).await?;
            debug!(
                "Chain UDP intermediate hop {}/{}: {} -> {} (TCP)",
                index + 1,
                self.subsequent.len() - 1,
                proxy.proxy_location(),
                next.location()
            );
            stream = proxy.setup_tcp_stream(stream, &next).await?.client_stream;
        }
        Ok(stream)
    }
    async fn connect_initial_tcp(
        &self,
        first_target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        match self.initial.as_ref() {
            InitialHopEntry::Direct(socket) | InitialHopEntry::Wireguard(socket) => {
                self.initial_socket(socket.as_ref(), first_target, resolver)
                    .await
            }
            InitialHopEntry::Proxy { socket, proxy } => {
                self.initial_proxy(socket, proxy.as_ref(), first_target, resolver)
                    .await
            }
        }
    }
    async fn initial_socket(
        &self,
        socket: &dyn SocketConnector,
        first_target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        debug!(
            "Initial hop: {:?} -> {}",
            self.initial,
            first_target.location()
        );
        let dns = self.hop_dns(0, resolver);
        let target =
            target::direct_tcp(target::socket_strategy(socket), first_target, &dns).await?;
        Ok(TcpClientSetupResult {
            client_stream: socket.connect(&dns, &target).await?,
            early_data: None,
        })
    }

    async fn initial_proxy(
        &self,
        socket: &Arc<dyn SocketConnector>,
        proxy: &dyn ProxyConnector,
        first_target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let dns = self.hop_dns(0, resolver);
        let first_target = target::stream_target(proxy, first_target, &dns).await?;
        if self.subsequent.is_empty()
            && let Some(result) = proxy.try_reuse_tcp_stream(&first_target).await?
        {
            return Ok(result);
        }
        debug!(
            "Initial hop: Proxy {} -> {}",
            proxy.proxy_location(),
            first_target.location()
        );
        setup_proxy(socket, proxy, resolver, &first_target).await
    }
    async fn connect_carrier_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.selected_route(resolver)
            .connect_datagrams(target)
            .await
    }

    async fn connect_single_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        debug!(
            "Chain UDP connect: 1 hop (initial IS final), target={}",
            target.location()
        );
        match self.initial.as_ref() {
            InitialHopEntry::Direct(socket) | InitialHopEntry::Wireguard(socket) => {
                debug!("Chain UDP: {:?}", self.initial);
                socket.connect_udp_bidirectional(resolver, target).await
            }
            InitialHopEntry::Proxy { proxy, .. } if proxy.greeting().is_some() => {
                self.connect_carrier_udp(resolver, target).await
            }
            InitialHopEntry::Proxy { socket, proxy } => {
                let stream = dial_proxy(socket, proxy.as_ref(), resolver).await?;
                proxy.setup_udp_bidirectional(stream, target).await
            }
        }
    }
}

impl SelectedPath {
    fn log_udp_chain(&self, target: &NetLocation) {
        debug!(
            "Chain UDP connect: 1 initial + {} intermediate + 1 final (UDP) hop(s), target={}",
            self.subsequent.len() - 1,
            target
        );
    }
}

pub(super) async fn setup_proxy(
    socket: &Arc<dyn SocketConnector>,
    proxy: &dyn ProxyConnector,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) -> std::io::Result<TcpClientSetupResult> {
    let Some(greeting) = proxy.greeting() else {
        return proxy
            .setup_tcp_stream(dial_proxy(socket, proxy, resolver).await?, target)
            .await;
    };
    let address = proxy.proxy_location().into();
    let dns = target::bootstrap(resolver);
    let stream = socket.connect_greeted(&dns, &address, greeting).await?;
    greeting.finish(stream, target).await
}

async fn dial_proxy(
    socket: &Arc<dyn SocketConnector>,
    proxy: &dyn ProxyConnector,
    resolver: &Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn AsyncStream>> {
    socket
        .connect(&target::bootstrap(resolver), &proxy.proxy_location().into())
        .await
}
