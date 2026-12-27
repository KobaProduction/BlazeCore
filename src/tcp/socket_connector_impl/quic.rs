use super::*;
use crate::tcp::carrier_dialer::QuicCarrier;

use crate::resources::NetworkCheckpoint;
use parking_lot::RwLock;

#[derive(Debug)]
pub(super) struct SharedSockets {
    pub target: NetLocation,
    pub bind_interface: Option<String>,
    pub obfs: Option<Obfuscation>,
    pub buffers: QuicBuffers,
    pub config: quinn::ClientConfig,
    pub resources: Arc<ResourceScope>,
}

#[derive(Debug)]
struct Generation {
    checkpoint: NetworkCheckpoint,
    endpoints: Vec<Arc<QuicEndpoint>>,
}

#[derive(Debug)]
pub(super) struct SharedPool {
    sockets: SharedSockets,
    current: RwLock<Generation>,
}

impl SharedSockets {
    fn socket(&self, egress: &EgressSockets) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let bind_interface = self.bind_interface.clone();
        let udp_socket = if self.target.address().hostname().is_some() {
            egress.hostname_udp(bind_interface)?
        } else {
            egress.udp(self.target.address().is_ipv6(), bind_interface)?
        };
        wrap_quic_socket(
            udp_socket.into_std()?,
            self.buffers.socket_buffer,
            self.obfs.as_ref(),
        )
    }

    fn endpoint(&self, egress: &EgressSockets) -> io::Result<Arc<QuicEndpoint>> {
        let mut endpoint = QuicEndpoint::with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            self.socket(egress)?,
            self.buffers.memory_bytes,
            self.resources.clone(),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }

    fn generation(&self, egress: &EgressSockets, count: usize) -> io::Result<Generation> {
        let checkpoint = self.resources.network_revision().checkpoint();
        let endpoints = (0..count)
            .map(|_| self.endpoint(egress))
            .collect::<io::Result<_>>()?;
        Ok(Generation {
            checkpoint,
            endpoints,
        })
    }
}

impl SharedPool {
    fn refresh(&self, egress: &EgressSockets) -> io::Result<()> {
        let revision = self.sockets.resources.network_revision();
        if self.current.read().checkpoint == revision.checkpoint() {
            return Ok(());
        }
        let mut current = self.current.write();
        if current.checkpoint != revision.checkpoint() {
            // Existing carriers keep the old socket alive until their last Arc drops.
            let next = self.sockets.generation(egress, current.endpoints.len())?;
            revision.if_current(next.checkpoint, || *current = next)?;
        }
        Ok(())
    }

    fn select(&self, egress: &EgressSockets, next: &AtomicU8) -> io::Result<Arc<QuicEndpoint>> {
        self.refresh(egress)?;
        let current = self.current.read();
        let revision = self.sockets.resources.network_revision();
        revision.if_current(current.checkpoint, || {
            let index = next.fetch_add(1, Ordering::Relaxed) as usize % current.endpoints.len();
            current.endpoints[index].clone()
        })
    }

    #[cfg(test)]
    pub(super) fn set_config(&mut self, config: quinn::ClientConfig) {
        for endpoint in &mut self.current.get_mut().endpoints {
            Arc::get_mut(endpoint)
                .unwrap()
                .set_default_client_config(config.clone());
        }
        self.sockets.config = config;
    }

    #[cfg(all(test, windows))]
    pub(super) fn first(&self) -> Arc<QuicEndpoint> {
        self.current.read().endpoints[0].clone()
    }
}

impl QuicEndpoints {
    pub(super) fn shared(
        sockets: SharedSockets,
        count: usize,
        egress: EgressSockets,
    ) -> io::Result<Self> {
        let current = RwLock::new(sockets.generation(&egress, count)?);
        Ok(Self::Shared {
            egress,
            endpoints: Box::new(SharedPool { sockets, current }),
            next_index: AtomicU8::new(0),
        })
    }

    pub(super) fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        match self {
            Self::Shared {
                egress,
                endpoints,
                next_index,
            } => {
                egress.check_outbound_address(address.ip())?;
                endpoints.select(egress, next_index)
            }
            Self::Hopping(hopping) => hopping.open(address, bind_interface),
            Self::ChromeInitial(dedicated) => dedicated.open(address, bind_interface),
        }
    }
}

impl ChromeInitialEndpoint {
    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        // A zero-length source CID needs a fresh local address for each connection.
        let socket = self.egress.udp_for(address, bind_interface)?.into_std()?;
        let socket = wrap_quic_socket(socket, self.socket_buffer, None)?;
        let mut endpoint = QuicEndpoint::with_abstract_socket(
            quic_profile::endpoint_config(),
            None,
            socket,
            self.memory_bytes,
            self.resources.clone(),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }
}

impl HoppingEndpoint {
    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        let obfs = self.obfs.clone();
        let socket_buffer = self.socket_buffer;
        let egress = self.egress.clone();
        let factory = Arc::new(move || {
            let socket = egress
                .udp_for(address, bind_interface.clone())?
                .into_std()?;
            wrap_quic_socket(socket, socket_buffer, obfs.as_ref())
        });
        let socket = crate::quic_client::hop::HoppingSocket::new(factory, address, &self.settings)?;
        let mut endpoint = QuicEndpoint::with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            self.memory_bytes,
            self.resources.clone(),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }
}

fn wrap_quic_socket(
    socket: std::net::UdpSocket,
    buffer_size: usize,
    obfs: Option<&Obfuscation>,
) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    crate::socket_util::set_udp_socket_buffers(socket2::SockRef::from(&socket), buffer_size);
    let socket = quinn::TokioRuntime.wrap_udp_socket(socket)?;
    Ok(match obfs {
        Some(obfs) => {
            crate::quic_client::salamander::Salamander::wrap(socket, obfs.password().clone())
        }
        None => socket,
    })
}

async fn candidates(
    resolver: &Arc<dyn Resolver>,
    address: &ResolvedLocation,
) -> io::Result<Vec<SocketAddr>> {
    let mut addresses = match (address.resolved_addr(), address.route_candidates()) {
        (Some(address), _) => vec![address],
        (None, Some(checked)) => checked.to_vec(),
        (None, None) => resolve_addresses(resolver, address.location()).await?,
    };
    if address.address().hostname().is_some() {
        addresses.sort_by_key(SocketAddr::is_ipv6);
    }
    Ok(addresses)
}

struct Dial<'a> {
    endpoints: &'a QuicEndpoints,
    bind_interface: Option<&'a str>,
    domain: &'a str,
    native: bool,
}
impl Dial<'_> {
    async fn connect(&self, address: SocketAddr) -> io::Result<QuicCarrier> {
        let endpoint = self
            .endpoints
            .open(address, self.bind_interface.map(str::to_owned))
            .inspect_err(|error| debug!("QUIC socket creation for {address} failed: {error}"))?;
        let connection = match endpoint.connect(address, self.domain) {
            Ok(connecting) if self.native => {
                tokio::time::timeout(NATIVE_QUIC_ATTEMPT_TIMEOUT, connecting)
                    .await
                    .map_err(std::io::Error::from)
                    .and_then(|result| result.map_err(std::io::Error::other))
            }
            Ok(connecting) => connecting.await.map_err(std::io::Error::other),
            Err(error) => Err(std::io::Error::other(error)),
        }?;
        Ok(QuicCarrier {
            connection,
            _endpoint: endpoint,
        })
    }
    async fn first<T>(
        &self,
        addresses: Vec<SocketAddr>,
        open: impl AsyncFn(QuicCarrier) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut last_error = std::io::Error::other("no resolved addresses succeeded");
        for address in addresses {
            let result = match self.connect(address).await {
                Ok(carrier) => open(carrier).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(result) => return Ok(result),
                Err(error) => {
                    debug!("QUIC connection to {address} failed: {error}");
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }
}
impl SocketConnectorImpl {
    fn dial<'a>(&'a self, verification_name: &'a str) -> io::Result<Dial<'a>> {
        let TransportConfig::Quic {
            endpoints,
            sni_hostname,
            native,
        } = &self.transport
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "not a QUIC socket connector",
            ));
        };
        let domain = sni_hostname.as_deref().unwrap_or(verification_name);
        let dial = Dial {
            endpoints,
            bind_interface: self.bind_interface.as_deref(),
            domain,
            native: *native,
        };
        Ok(dial)
    }
    pub(super) async fn connect_quic_candidates<T>(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        open: impl AsyncFn(QuicCarrier) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let verification_name = address.address().to_string();
        let dial = self.dial(&verification_name)?;
        let addresses = candidates(resolver, address).await?;
        dial.first(addresses, open).await
    }
}
