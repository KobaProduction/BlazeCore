//! Windows TUN startup for a packet device.

use std::{future::ready, io, sync::Arc};

use crate::{
    config::ResolvedTunConfig, ip_stack::packet_io::PacketIo, resolver::Resolver,
    tcp::chain_builder::ClientTransportFactory,
};

use super::{
    StackConfig, TcpStackDirect, TunShutdown, TunTask, WindowsDeviceConfig, WindowsPacketIo,
    proxy_selector_for_workers, relay_tun, report_startup, spawn_tun_task,
};

pub(crate) async fn start_tun_server_for_workers(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<TunTask> {
    if config.auto_route {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed TUN requires the process network session",
        ));
    }
    let device = match config.windows_packet_bridge {
        Some(guid) => WindowsDeviceConfig::for_packet_bridge(&config, guid)?,
        None => WindowsDeviceConfig::new(&config)?,
    };
    start_with_device(
        config,
        resolver,
        async move { tokio::task::spawn_blocking(move || WindowsPacketIo::open(device)).await? },
        transport,
    )
    .await
}

pub(crate) async fn start_windows_tun(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    device: impl PacketIo,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<TunTask> {
    WindowsDeviceConfig::new(&config)?;
    start_with_device(config, resolver, ready(Ok(device)), transport).await
}

// Keep the concrete device futures off the process startup and reload stack.
fn start_with_device<'a, D: PacketIo>(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    device: impl Future<Output = io::Result<D>> + Send + 'static,
    transport: &'a ClientTransportFactory<'_>,
) -> futures::future::BoxFuture<'a, io::Result<TunTask>> {
    Box::pin(async move {
        if config.stack == crate::config::tun::TunStack::RawIp {
            return start_raw(config, device).await;
        }
        let selector = proxy_selector_for_workers(&config, resolver.clone(), transport)?;
        let clients = super::runtime::RelayClients::new(selector, resolver, transport.resources());
        spawn_tun_task(TunShutdown::Managed, move |shutdown, started| async move {
            let mut started = Some(started);
            let result = run_device(config, device, clients, shutdown, &mut started).await;
            report_startup(result, started)
        })
        .await
    })
}
type Shutdown = tokio::sync::oneshot::Receiver<()>;
type Ready = Option<tokio::sync::oneshot::Sender<io::Result<()>>>;

async fn start_raw<D: PacketIo>(
    config: ResolvedTunConfig,
    device: impl Future<Output = io::Result<D>> + Send + 'static,
) -> io::Result<TunTask> {
    let handle = config
        .packet_port
        .clone()
        .ok_or_else(|| io::Error::other("raw IP packet port is not prepared"))?;
    spawn_tun_task(TunShutdown::Managed, move |shutdown, started| async move {
        let mut started = Some(started);
        let result = async {
            let wake = crate::ip_stack::wake::Wake::new;
            crate::packet_router::tun::run(device.await?, handle, wake()?, shutdown, &mut started)
                .await
        }
        .await;
        report_startup(result, started)
    })
    .await
}

async fn run_device<D: PacketIo>(
    config: ResolvedTunConfig,
    device: impl Future<Output = io::Result<D>> + Send + 'static,
    clients: super::runtime::RelayClients,
    shutdown: Shutdown,
    started: &mut Ready,
) -> io::Result<()> {
    let stack = StackConfig::from(&config);
    let device = device.await?;
    if config.stack == crate::config::tun::TunStack::Hybrid {
        let attachment = (device, crate::ip_stack::wake::Wake::new()?);
        let clients = super::hybrid::FlowClients {
            relay: clients,
            admission: None,
        };
        return super::hybrid::run(config, attachment, shutdown, started, clients).await;
    }
    let tcp_stack = TcpStackDirect::with_device(device, stack.clone(), None)?;
    relay_tun(tcp_stack, stack, clients, shutdown, started).await
}
