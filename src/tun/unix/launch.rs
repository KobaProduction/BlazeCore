//! Select the Unix descriptor and dispatch the configured packet plane.
use super::{
    OwnedFd, RelayClients, ResolvedTunConfig, RetainedIngress, TunClientFactory, TunServerConfig,
    TunStartup, device, oneshot, run_tun_server_inner,
};
use crate::tun::{hybrid, resolve_tun_fd};
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(target_os = "linux")]
use {crate::tun::offload, std::os::fd::AsRawFd};

pub(super) fn open_unix_packet_io(
    config: &TunServerConfig,
    retained: Option<RetainedIngress>,
    owned_fd: Option<OwnedFd>,
    offload: bool,
) -> std::io::Result<device::unix::UnixPacketIo> {
    let has_configured_fd = config.raw_fd.is_some() || owned_fd.is_some();
    let (fd, offload) = if let Some(ingress) = retained {
        (ingress.device.duplicate()?, ingress.device.offload)
    } else if let Some(fd) = resolve_tun_fd(config.raw_fd, owned_fd)? {
        (fd, false)
    } else {
        create_with_fallback(config, offload)?
    };
    let packet_information = config.packet_information
        || (!has_configured_fd && cfg!(any(target_os = "macos", target_os = "ios")));
    device::unix::UnixPacketIo::attach(
        fd,
        config.mtu,
        device::unix::Framing {
            packet_information,
            offload,
        },
    )
}

fn create_with_fallback(
    config: &TunServerConfig,
    offload: bool,
) -> std::io::Result<(OwnedFd, bool)> {
    let create = |offload| -> std::io::Result<OwnedFd> {
        let device = config.create_device(offload)?;
        #[cfg(target_os = "linux")]
        if offload {
            offload::configure(device.as_raw_fd())?;
        }
        Ok(unsafe { OwnedFd::from_raw_fd(device.into_raw_fd()) })
    };
    match create(offload) {
        Ok(fd) => Ok((fd, offload)),
        Err(error) if offload && config.segmentation_offload.is_none() => {
            log::warn!("TUN transmit offload unavailable: {error}; using ordinary packets");
            create(false).map(|fd| (fd, false))
        }
        Err(error) => Err(error),
    }
}

fn validate_managed_tun(
    config: &ResolvedTunConfig,
    startup: &TunStartup<'_>,
) -> std::io::Result<()> {
    if config.auto_route && startup.retained.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed TUN requires the process network session",
        ));
    }
    Ok(())
}
pub(super) async fn run_tun_from_config_inner(
    config: ResolvedTunConfig,
    shutdown_rx: oneshot::Receiver<()>,
    startup: TunStartup<'_>,
    clients: TunClientFactory<'_>,
) -> std::io::Result<()> {
    validate_managed_tun(&config, &startup)?;
    if config.stack == crate::config::tun::TunStack::RawIp {
        return run_raw(config, shutdown_rx, startup).await;
    }
    let relay = RelayClients::new(
        clients.build(&config)?,
        clients.resolver.clone(),
        clients.resources(),
    );
    if config.stack == crate::config::tun::TunStack::Hybrid {
        return run_hybrid(config, shutdown_rx, startup, relay).await;
    }
    let tun_server_config = unix_tun_settings(config, startup.owned_fd.is_some());
    run_tun_server_inner(tun_server_config, relay, shutdown_rx, startup).await
}

async fn run_raw(
    config: ResolvedTunConfig,
    shutdown_rx: oneshot::Receiver<()>,
    startup: TunStartup<'_>,
) -> std::io::Result<()> {
    let handle = config
        .packet_port
        .clone()
        .ok_or_else(|| std::io::Error::other("raw IP packet port is not prepared"))?;
    let settings = unix_tun_settings(config.clone(), startup.owned_fd.is_some());
    let device = open_unix_packet_io(&settings, startup.retained, startup.owned_fd, false)?;
    #[cfg(target_os = "linux")]
    device.verify_packet_bridge(&config)?;
    crate::packet_router::tun::run(
        device,
        handle,
        crate::ip_stack::wake::Wake::new()?,
        shutdown_rx,
        startup.ready,
    )
    .await
}
async fn run_hybrid(
    config: ResolvedTunConfig,
    shutdown_rx: oneshot::Receiver<()>,
    startup: TunStartup<'_>,
    relay: RelayClients,
) -> std::io::Result<()> {
    let settings = unix_tun_settings(config.clone(), startup.owned_fd.is_some());
    let admission = startup
        .retained
        .as_ref()
        .and_then(|ingress| ingress.tcp_admission.clone());
    let device = open_unix_packet_io(&settings, startup.retained, startup.owned_fd, false)?;
    let clients = hybrid::FlowClients { relay, admission };
    let attachment = (device, crate::ip_stack::wake::Wake::new()?);
    Box::pin(hybrid::run(
        config,
        attachment,
        shutdown_rx,
        startup.ready,
        clients,
    ))
    .await
}

fn unix_tun_settings(config: ResolvedTunConfig, attached: bool) -> TunServerConfig {
    let mut tun_server_config = TunServerConfig {
        mtu: config.mtu,
        tcp_enabled: config.tcp_enabled,
        udp_enabled: config.udp_enabled,
        icmp_enabled: config.icmp_enabled,
        resource_limits: config.resource_limits.clone(),
        segmentation_offload: config.segmentation_offload,
        address: config.address,
        netmask: config.netmask,
        destination: config.destination,
        ..TunServerConfig::new()
    };
    configure_descriptor(&mut tun_server_config, config, attached);
    tun_server_config
}
fn configure_descriptor(server: &mut TunServerConfig, config: ResolvedTunConfig, attached: bool) {
    let fd = config.device_fd;
    let packet_information = config.packet_information;
    let name = config.settings.device_name;
    if let Some(name) = name {
        println!("Starting TUN server on device {}", name);
        server.tun_name = Some(name);
    }
    let automatic = (attached || fd.is_some()) && cfg!(any(target_os = "ios", target_os = "macos"));
    server.packet_information = packet_information.unwrap_or(automatic);
    if let Some(fd) = fd {
        server.raw_fd = Some(fd);
        println!("Starting TUN server from device FD {}", fd);
    }
}
