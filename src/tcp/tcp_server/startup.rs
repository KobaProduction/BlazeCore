use super::*;
use super::{accept::Server, listeners::check_unique};
use crate::address::NetLocationPortRange;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::ResolvedServerProxyConfig;
use crate::tcp::tcp_server_handler_factory::{HandlerServices, create_tcp_server_handler_shared};
use std::io;
use tokio_util::sync::CancellationToken;

type Handler = Arc<dyn TcpServerHandler>;
struct Startup {
    protocol: ResolvedServerProxyConfig,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    services: HandlerServices,
    tcp_config: ServerTcpConfig,
    resources: Arc<ResourceScope>,
    admission: Option<CancellationToken>,
}
struct Bound {
    listener: Arc<tokio::net::TcpListener>,
    handler: Handler,
}

pub(super) async fn start_tcp_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    sockets: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
    internal: &mut InternalInbounds,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let bind_location = config.bind_location.clone();
    println!(
        "Starting {} TCP server at {}",
        config.protocol, bind_location
    );
    let services = internal.services(config.name.as_deref(), factory, security)?;
    let startup = Startup::new(config, resolver, sockets, factory, services)?;
    match bind_location {
        BindLocation::Unspecified {} | BindLocation::Internal { .. } => {
            Err(io::Error::other("TCP listener requires an address"))
        }
        BindLocation::Address(addresses) => {
            startup.bind(addresses.into_vec(), sockets, factory.egress())
        }
        BindLocation::Path(path) => startup.unix(path).await,
    }
}

impl Startup {
    fn new(
        config: ResolvedServerConfig,
        resolver: Arc<dyn Resolver>,
        sockets: &TcpListeners,
        factory: &ClientTransportFactory<'_>,
        services: HandlerServices,
    ) -> std::io::Result<Self> {
        let selector = selector(&config, &resolver, factory)?;
        Ok(Self {
            protocol: config.protocol,
            selector,
            resolver,
            services,
            tcp_config: config.tcp_settings.unwrap_or_default(),
            resources: factory.resources().clone(),
            admission: sockets.admission.clone(),
        })
    }

    fn handler(&mut self, ip: Option<IpAddr>) -> io::Result<Handler> {
        let handler = create_tcp_server_handler_shared(
            self.protocol.clone(),
            &self.selector,
            &self.resolver,
            ip,
            &mut self.services,
        )?;
        Ok(handler.into())
    }

    fn cached_handler(
        &mut self,
        handlers: &mut HashMap<IpAddr, Handler>,
        ip: IpAddr,
    ) -> io::Result<Handler> {
        use std::collections::hash_map::Entry;
        let handler = match handlers.entry(ip) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(self.handler(Some(ip))?),
        };
        Ok(handler.clone())
    }
    fn bind(
        mut self,
        addresses: Vec<NetLocationPortRange>,
        sockets: &mut TcpListeners,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<Vec<JoinHandle<()>>> {
        // Shares protocol state across ports without reusing an interface-specific UDP bind IP.
        let mut handlers: HashMap<IpAddr, Handler> = HashMap::new();
        let mut listeners = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for address in addresses {
            for addr in address.to_socket_addrs_for(egress)? {
                check_unique(&mut seen, addr)?;
                let listener = sockets.bind_with_egress(addr, egress)?;
                let handler = self.cached_handler(&mut handlers, addr.ip())?;
                listeners.push(Bound { listener, handler });
            }
        }
        // Only accept loops own this guard. Draining sessions may finish, but
        // must never dial a port reassigned to the next generation.
        let owner = Arc::new(self.services.lifetime.clone().drop_guard());
        Ok(listeners
            .into_iter()
            .map(|bound| self.spawn(bound, owner.clone()))
            .collect())
    }
    fn server(&self, handler: Handler) -> Server {
        Server {
            pending: self.services.pending.clone(),
            handler,
            resolver: self.resolver.clone(),
            resources: self.resources.clone(),
        }
    }

    fn spawn(&self, bound: Bound, owner: Arc<tokio_util::sync::DropGuard>) -> JoinHandle<()> {
        let server = self.server(bound.handler);
        let admission = self.admission.clone();
        let tcp_config = self.tcp_config.clone();
        tokio::spawn(async move {
            let _owner = owner;
            admit(admission).await;
            server.tcp(bound.listener, tcp_config).await;
        })
    }

    #[cfg(unix)]
    async fn unix(mut self, path: std::path::PathBuf) -> io::Result<Vec<JoinHandle<()>>> {
        let listener = unix_listener(path).await?;
        self.services = self.services.with_unix_udp_control();
        let handler = self.handler(None)?;
        let server = self.server(handler);
        let admission = self.admission;
        let handle = tokio::spawn(async move {
            admit(admission).await;
            server.unix(listener).await;
        });
        Ok(vec![handle])
    }
    #[cfg(not(unix))]
    async fn unix(self, _path: std::path::PathBuf) -> io::Result<Vec<JoinHandle<()>>> {
        Err(io::Error::other(
            "Unix sockets are not supported on this platform",
        ))
    }
}

async fn admit(admission: Option<CancellationToken>) {
    // Uncommitted flows must not outlive rollback through graceful draining.
    if let Some(admission) = admission {
        admission.cancelled().await;
    }
}
pub(super) fn selector(
    config: &ResolvedServerConfig,
    resolver: &Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<Arc<ClientProxySelector>> {
    let rules = config.rules.clone().into_vec();
    // We should always have a direct entry.
    assert!(!rules.is_empty());
    let selector = create_tcp_client_proxy_selector_for_workers(rules, resolver.clone(), factory)?
        .with_sniff(config.sniff);
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    let selector = selector.with_live_route(factory, config.name.as_deref());
    Ok(Arc::new(selector))
}
#[cfg(unix)]
async fn unix_listener(path_buf: std::path::PathBuf) -> io::Result<tokio::net::UnixListener> {
    if tokio::fs::symlink_metadata(&path_buf).await.is_ok() {
        println!(
            "WARNING: replacing file at socket path {}",
            path_buf.display()
        );
        tokio::fs::remove_file(&path_buf).await?;
    }
    crate::socket_util::new_unix_listener(path_buf, 4096)
}
