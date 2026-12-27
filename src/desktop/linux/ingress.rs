use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use futures::TryStreamExt;
use rtnetlink::Handle;
use rtnetlink::packet_route::{
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags},
    link::LinkFlags,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;

#[cfg(test)]
use crate::clock::RuntimeClock;
use crate::config::ResolvedTunConfig;
#[cfg(test)]
use crate::resolver::Resolver;
use crate::tun::{TunClientFactory, TunTask};
#[cfg(test)]
use crate::{tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount};

use super::spec::Spec;

pub(crate) struct Ingress {
    egress: crate::socket_util::EgressSockets,
    device: Arc<crate::tun::RetainedDevice>,
    listeners: Vec<Arc<TcpListener>>,
}

#[cfg(test)]
pub(super) struct TestClients<'a> {
    resolver: Arc<dyn Resolver>,
    resources: &'a Arc<crate::resources::ResourceScope>,
}
#[cfg(test)]
impl<'a> TestClients<'a> {
    pub(super) fn new(
        resolver: Arc<dyn Resolver>,
        resources: &'a Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self {
            resolver,
            resources,
        }
    }
}

#[derive(Clone)]
struct Redirect {
    route: crate::routing::PacketRoute,
    resources: Arc<crate::resources::ResourceScope>,
    egress: crate::socket_util::EgressSockets,
}

impl Redirect {
    fn connect(
        &self,
        stream: TcpStream,
        source: SocketAddr,
    ) -> Option<impl Future<Output = ()> + use<>> {
        let target = match original_destination(&stream, &self.egress) {
            Ok(target) => target,
            Err(error) => {
                log::debug!("Rejected redirect connection: {error}");
                return None;
            }
        };
        let route = self.route.clone();
        let resources = self.resources.clone();
        Some(async move {
            let target = crate::address::NetLocation::from_ip_addr(target.ip(), target.port());
            let _ = crate::routing::packet_tcp::handle_tcp_connection(
                stream,
                target,
                route,
                Some(source),
                &resources,
            )
            .await;
        })
    }
}

impl Ingress {
    pub(super) async fn new(
        spec: &Spec,
        device: crate::tun::RetainedDevice,
        handle: &Handle,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<Self> {
        let listeners = Self::redirect_listeners(spec, handle, egress).await?;
        Ok(Self {
            egress: egress.clone(),
            device: Arc::new(device),
            listeners,
        })
    }
    async fn redirect_listeners(
        spec: &Spec,
        handle: &Handle,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<Vec<Arc<TcpListener>>> {
        let mut listeners = Vec::new();
        if spec.redirect {
            let available = loopback_available(handle).await?;
            for ipv6 in super::routes::families(spec) {
                let address = SocketAddr::new(Self::loopback(ipv6), 0);
                if let Some(listener) =
                    Self::bind_redirect(address, available[usize::from(ipv6)], egress)?
                {
                    listeners.push(Arc::new(listener));
                }
            }
        }
        Ok(listeners)
    }
    fn loopback(ipv6: bool) -> IpAddr {
        if ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
    }
    fn bind_redirect(
        address: SocketAddr,
        available: bool,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<Option<TcpListener>> {
        let listener = Self::listen(address, available, egress);
        match listener {
            Ok(listener) => Ok(Some(listener)),
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                log::warn!(
                    "Managed TCP REDIRECT on {address} unavailable: {error}; IPv{} TCP remains captured through the TUN engine",
                    if address.is_ipv6() { 6 } else { 4 },
                );
                Ok(None)
            }
            Err(error) => Err(io::Error::new(
                error.kind(),
                format!("failed to bind managed TCP REDIRECT listener on {address}: {error}"),
            )),
        }
    }
    fn listen(
        address: SocketAddr,
        available: bool,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<TcpListener> {
        if !available {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "loopback address is not usable on an active loopback interface",
            ))
        } else {
            egress.tcp_listener(address, 1024, None)
        }
    }

    pub(super) fn ports(&self) -> io::Result<[Option<u16>; 2]> {
        let mut ports = [None, None];
        for listener in &self.listeners {
            let address = listener.local_addr()?;
            ports[usize::from(address.is_ipv6())] = Some(address.port());
        }
        Ok(ports)
    }

    pub(super) async fn check_redirects(&self, handle: &Handle) -> io::Result<()> {
        if self.listeners.is_empty() {
            return Ok(());
        }
        let available = loopback_available(handle).await?;
        for (family, port) in self.ports()?.into_iter().enumerate() {
            if port.is_some() && !available[family] {
                return Err(io::Error::other(format!(
                    "IPv{} loopback is unavailable while TCP REDIRECT is configured; restart managed capture to use the TUN engine",
                    if family == 0 { 4 } else { 6 },
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn tcp_admission(config: &ResolvedTunConfig) -> Option<Arc<Semaphore>> {
        config
            .resource_limits
            .tcp_connection_limit()
            .map(|limit| Arc::new(Semaphore::new(limit.min(Semaphore::MAX_PERMITS))))
    }

    #[cfg(test)]
    pub(super) async fn start(
        &self,
        config: &ResolvedTunConfig,
        clients: TestClients<'_>,
        admission: Option<Arc<Semaphore>>,
        tasks: &mut Vec<TunTask>,
    ) -> io::Result<()> {
        self.start_for_workers(
            config,
            admission,
            tasks,
            TunClientFactory::new(
                clients.resolver,
                &ClientTransportFactory::new(
                    clients.resources,
                    WorkerCount::STANDALONE,
                    &Arc::new(RuntimeClock::default()),
                    &self.egress,
                ),
            ),
        )
        .await
    }

    pub(crate) async fn start_for_workers(
        &self,
        config: &ResolvedTunConfig,
        admission: Option<Arc<Semaphore>>,
        tasks: &mut Vec<TunTask>,
        clients: TunClientFactory<'_>,
    ) -> io::Result<()> {
        let task = crate::tun::start_tun_server_retained(
            config.clone(),
            self.device.clone(),
            admission.clone(),
            clients.clone(),
        )
        .await?;
        // Registers the TUN task for caller cleanup before fallible REDIRECT setup.
        tasks.push(task);
        tasks.extend(self.start_redirects_with(config, admission, clients)?);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn start_redirects(
        &self,
        config: &ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<Arc<Semaphore>>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Vec<TunTask>> {
        self.start_redirects_with(
            config,
            admission,
            TunClientFactory::new(
                resolver,
                &ClientTransportFactory::new(
                    resources,
                    WorkerCount::STANDALONE,
                    &Arc::new(RuntimeClock::default()),
                    &self.egress,
                ),
            ),
        )
    }

    fn start_redirects_with(
        &self,
        config: &ResolvedTunConfig,
        admission: Option<Arc<Semaphore>>,
        clients: TunClientFactory<'_>,
    ) -> io::Result<Vec<TunTask>> {
        if self.listeners.is_empty() {
            return Ok(Vec::new());
        }
        let route =
            crate::routing::PacketRoute::new(clients.build(config)?, clients.resolver.clone());
        let redirect = Redirect {
            route,
            egress: self.egress.clone(),
            resources: clients.resources().clone(),
        };
        Ok(self.spawn_redirects(redirect, admission))
    }
    fn spawn_redirects(
        &self,
        redirect: Redirect,
        admission: Option<Arc<Semaphore>>,
    ) -> Vec<TunTask> {
        self.listeners
            .iter()
            .map(|listener| {
                let redirect = redirect.clone();
                start_redirect(
                    listener.clone(),
                    admission.clone(),
                    move |stream, source| redirect.connect(stream, source),
                )
            })
            .collect()
    }
}

async fn loopback_available(handle: &Handle) -> io::Result<[bool; 2]> {
    // Nonlocal binding can succeed without an address or a local delivery route.
    let Some(link) = super::routes::link(handle, "lo").await? else {
        return Ok([false; 2]);
    };
    let flags = link.header.flags;
    if !flags.contains(LinkFlags::Up | LinkFlags::Loopback) {
        return Ok([false; 2]);
    }
    let addresses = super::routes::request(
        handle
            .address()
            .get()
            .set_link_index_filter(link.header.index)
            .execute()
            .try_collect::<Vec<_>>(),
    )
    .await?;
    Ok(available_families(addresses))
}
type AddressMessage = rtnetlink::packet_route::address::AddressMessage;
fn usable(address: &AddressMessage) -> bool {
    if address
        .header
        .flags
        .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
    {
        return false;
    }
    !address.attributes.iter().any(|attribute| match attribute {
        AddressAttribute::Flags(flags) => {
            flags.intersects(AddressFlags::Tentative | AddressFlags::Dadfailed)
        }
        _ => false,
    })
}
fn available_families(addresses: Vec<AddressMessage>) -> [bool; 2] {
    let mut available = [false; 2];
    for attribute in addresses
        .iter()
        .filter(|a| usable(a))
        .flat_map(|address| &address.attributes)
    {
        if let AddressAttribute::Address(ip) | AddressAttribute::Local(ip) = attribute {
            match *ip {
                IpAddr::V4(Ipv4Addr::LOCALHOST) => available[0] = true,
                IpAddr::V6(Ipv6Addr::LOCALHOST) => available[1] = true,
                _ => {}
            }
        }
    }
    available
}

fn start_redirect<F>(
    listener: Arc<TcpListener>,
    admission: Option<Arc<Semaphore>>,
    mut handle: impl FnMut(TcpStream, SocketAddr) -> Option<F> + Send + 'static,
) -> TunTask
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (stream, source) = tokio::select! {
                biased;
                _ = &mut shutdown_rx => break,
                _ = connections.join_next(), if !connections.is_empty() => continue,
                _result = accept(&listener) => _result,
            };
            admit(&mut connections, &admission, &mut handle, stream, source);
        }
        connections.shutdown().await;
        Ok(())
    });
    TunTask::cooperative(shutdown_tx, task)
}
fn admit<F: Future<Output = ()> + Send + 'static>(
    connections: &mut JoinSet<()>,
    admission: &Option<Arc<Semaphore>>,
    handle: &mut impl FnMut(TcpStream, SocketAddr) -> Option<F>,
    stream: TcpStream,
    source: SocketAddr,
) {
    let permit = admission
        .as_ref()
        .map(|limit| limit.clone().try_acquire_owned())
        .transpose();
    let Ok(permit) = permit else { return };
    let Some(connection) = handle(stream, source) else {
        return;
    };
    connections.spawn(async move {
        let _permit = permit;
        connection.await;
    });
}

async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(connection) => return connection,
            Err(error) => {
                log::warn!("Redirect accept failed: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

fn original_destination(
    stream: &TcpStream,
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<SocketAddr> {
    let socket = socket2::SockRef::from(stream);
    let local = stream.local_addr()?;
    let original = if local.is_ipv6() {
        socket.original_dst_v6()?
    } else {
        socket.original_dst_v4()?
    };
    let target = original
        .as_socket()
        .ok_or_else(|| io::Error::other("invalid redirect address family"))?;
    validate_target(local, target)?;
    egress.apply_mark(socket, None)?;
    Ok(target)
}
fn validate_target(local: SocketAddr, target: SocketAddr) -> io::Result<()> {
    if target == local
        || target.ip().is_loopback()
        || target.ip().is_unspecified()
        || target.ip().is_multicast()
        || target.port() == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "connection was not redirected from an eligible destination",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
