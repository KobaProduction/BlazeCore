use super::*;
use crate::tcp::carrier_dialer::RouteNetwork;

impl SelectedRoute {
    fn socket(&self) -> &dyn SocketConnector {
        self.socket.as_ref()
    }

    fn first_proxy(&self) -> Option<&dyn ProxyConnector> {
        match self.initial.as_deref() {
            Some(InitialHopEntry::Proxy { proxy, .. }) => Some(proxy.as_ref()),
            _ => None,
        }
    }

    fn last_proxy(&self) -> Option<&dyn ProxyConnector> {
        self.subsequent
            .last()
            .map(|p| p.as_ref())
            .or_else(|| self.first_proxy())
    }

    #[cfg(any(unix, test))]
    pub(super) async fn pin_proxies(&mut self) -> std::io::Result<()> {
        let endpoints = self.resolve_proxies().await?;
        // Pin wire endpoints, not connector configurations: TLS still verifies the original name.
        self.pinned_proxies = Some(Arc::new(PinnedProxies {
            endpoints,
            // Shared forks bound nested address races linearly in the selected route depth.
            extra_attempts: tokio::sync::Semaphore::new(self.subsequent.len()),
        }));
        Ok(())
    }
    #[cfg(any(unix, test))]
    async fn resolve_proxies(
        &self,
    ) -> std::io::Result<std::collections::HashMap<NetLocation, Vec<std::net::SocketAddr>>> {
        let initial = self.first_proxy();
        let mut pinned = std::collections::HashMap::new();
        let bootstrap = target::bootstrap(&self.resolver);
        for proxy in initial
            .into_iter()
            .chain(self.subsequent.iter().map(AsRef::as_ref))
            // The directly dialed proxy retains the socket connector's address fallback.
            .skip(1)
        {
            let location = proxy.proxy_location();
            if pinned.contains_key(location) {
                continue;
            }
            let addresses = crate::resolver::resolve_addresses(&bootstrap, location).await?;
            pinned.insert(location.clone(), addresses);
        }
        Ok(pinned)
    }
    pub(super) fn prefix(&self, target: ResolvedLocation) -> Arc<dyn CarrierDialer> {
        let mut route = self.clone();
        route.resolver = target::bootstrap(&self.resolver);
        let native_socket = route.subsequent.is_empty()
            && matches!(
                route.initial.as_deref(),
                Some(InitialHopEntry::Proxy { .. })
            );
        if route.subsequent.pop().is_none() {
            // A pooled prefix must not retain the connector that owns its pool.
            route.initial = None;
        }
        let network = route.socket.network_revision().map(RouteNetwork::capture);
        let key = route.key(network.as_ref());
        Arc::new(PrefixDialer {
            route,
            target,
            key,
            network,
            native_socket,
        })
    }
    fn key(&self, network: Option<&RouteNetwork>) -> RouteKey {
        let mut identities = vec![Arc::as_ptr(&self.socket) as *const () as usize];
        if let Some(initial) = &self.initial {
            identities.push(Arc::as_ptr(initial) as usize);
        }
        identities.extend(
            self.subsequent
                .iter()
                .map(|p| Arc::as_ptr(p) as *const () as usize),
        );
        if let Some(network) = network {
            let epoch = network.epoch();
            identities.extend([epoch as usize, (epoch >> 32) as usize]);
        }
        RouteKey(identities)
    }
    pub(super) async fn connect_datagrams(
        &self,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if let Some(proxy) = self.last_proxy() {
            if !proxy.supports_udp() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "proxy route to the UDP relay has no datagram capability",
                ));
            }
            return self.proxy_datagrams(proxy, target).await;
        }
        self.socket()
            .connect_udp_bidirectional(&self.resolver, target)
            .await
    }

    async fn proxy_datagrams(
        &self,
        proxy: &dyn ProxyConnector,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let address: ResolvedLocation = proxy.proxy_location().into();
        let route = self.prefix(address.clone());
        if self.subsequent.is_empty()
            && let Some(greeting) = proxy.greeting()
        {
            let dns = target::bootstrap(&self.resolver);
            let stream = self
                .socket
                .connect_greeted(&dns, &address, greeting)
                .await?;
            return greeting.finish_udp(stream, route.as_ref(), target).await;
        }
        proxy.connect_udp_with_dialer(route, target).await
    }

    async fn connect_direct(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        Ok(TcpClientSetupResult {
            client_stream: self.socket().connect(&self.resolver, target).await?,
            early_data: None,
        })
    }

    pub(super) async fn connect(
        &self,
        target: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let Some(proxy) = self.last_proxy() else {
            return self.connect_direct(&target).await;
        };
        let target = target::stream_target(proxy, target, &self.resolver).await?;
        if self.subsequent.is_empty()
            && !proxy.needs_carrier_dialer()
            && let Some(result) = proxy.try_reuse_tcp_stream(&target).await?
        {
            return Ok(result);
        }
        if self.subsequent.is_empty() && proxy.greeting().is_some() {
            return path::setup_proxy(&self.socket, proxy, &self.resolver, &target).await;
        }
        proxy
            .connect_tcp_with_dialer(self.prefix(proxy.proxy_location().into()), &target)
            .await
    }
}

#[derive(Debug)]
struct PrefixDialer {
    route: SelectedRoute,
    target: ResolvedLocation,
    key: RouteKey,
    network: Option<RouteNetwork>,
    native_socket: bool,
}

#[async_trait::async_trait]
impl CarrierDialer for PrefixDialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }

    fn network(&self) -> Option<RouteNetwork> {
        self.network.clone()
    }

    fn native_socket_resolver(&self) -> std::io::Result<&Arc<dyn Resolver>> {
        if !self.native_socket {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "alternate XHTTP socket requires a first-hop proxy",
            ));
        }
        Ok(&self.route.resolver)
    }

    fn native_tcp(
        &self,
        alternate: Option<&NetLocation>,
    ) -> Option<crate::tcp::socket_connector_impl::NativeTcp<'_>> {
        if !self.native_socket {
            return None;
        }
        let target = alternate.map_or_else(|| self.target.clone(), ResolvedLocation::from);
        self.route.socket().native_tcp(&self.route.resolver, target)
    }

    async fn open_stream(&self) -> std::io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        self.stream_to(&self.target).await
    }

    async fn open_stream_to(
        &self,
        target: &NetLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        self.stream_to(&target.clone().into()).await
    }

    fn target(&self) -> Option<&NetLocation> {
        Some(self.target.location())
    }

    fn has_direct_peer(&self) -> bool {
        self.route.last_proxy().is_none()
    }

    async fn open_datagram_to(
        &self,
        target: &NetLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.route.connect_datagrams(target.clone().into()).await
    }

    async fn open_quic(&self) -> std::io::Result<QuicCarrier> {
        self.quic_to(&self.target).await
    }

    async fn open_quic_to(&self, target: &NetLocation) -> std::io::Result<QuicCarrier> {
        self.quic_to(&target.clone().into()).await
    }
}

impl PrefixDialer {
    async fn stream_to(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        let pinned = self
            .route
            .pinned_proxies
            .as_ref()
            .filter(|_| self.route.last_proxy().is_some());
        let result = if let Some(pinned) = pinned {
            self.connect_pinned(target, pinned).await?
        } else {
            self.route.connect(target.clone()).await?
        };
        Self::intermediate_stream(result)
    }
    fn intermediate_stream(
        result: TcpClientSetupResult,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        if result
            .early_data
            .as_ref()
            .is_some_and(|data| !data.is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected early data from intermediate proxy",
            ));
        }
        Ok(result.client_stream)
    }
    async fn connect_pinned(
        &self,
        target: &ResolvedLocation,
        pinned: &PinnedProxies,
    ) -> std::io::Result<TcpClientSetupResult> {
        let addresses = match pinned.endpoints.get(target.location()) {
            Some(addresses) => addresses.clone(),
            None => {
                crate::resolver::resolve_addresses(&self.route.resolver, target.location()).await?
            }
        };
        crate::tcp::socket_connector_impl::connect_tcp_candidates_bounded(
            addresses,
            Some(&pinned.extra_attempts),
            |address| {
                Ok(self
                    .route
                    .connect(NetLocation::from_ip_addr(address.ip(), address.port()).into()))
            },
        )
        .await
    }
    async fn quic_to(&self, target: &ResolvedLocation) -> std::io::Result<QuicCarrier> {
        if self.route.last_proxy().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "native QUIC requires a first-hop QUIC carrier",
            ));
        }
        self.route
            .socket()
            .connect_quic(&self.route.resolver, target)
            .await
    }
}
