use super::*;
use crate::ip_stack::{packet::PacketBuffer, packet_io::PacketIo, wake::WakeReceiver};
use crate::tun::{
    TunTask, WindowsPacketIo, start_windows_tun,
    windows_acceptance::{TEST_TIMEOUT, check_roundtrips},
};

use anyhow::Context;
use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2},
};

#[cfg(feature = "ffi")]
mod anti_dpi;

const LOOPBACK_RELAY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
const SERVICE_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 201);
pub(super) const SERVICE_TARGET: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 212);

struct IngressFlow {
    protocol: IpProtocol,
    destination_port: u16,
    source_port: Option<AtomicU16>,
    seen: AtomicBool,
}

impl IngressFlow {
    fn new(protocol: IpProtocol, destination_port: u16, source_port: Option<AtomicU16>) -> Self {
        Self {
            protocol,
            destination_port,
            source_port,
            seen: AtomicBool::new(false),
        }
    }

    fn seen(&self) -> bool {
        self.seen.load(Ordering::Relaxed)
    }

    fn observe(&self, protocol: IpProtocol, source_port: u16, destination_port: u16) {
        if self.protocol == protocol
            && self.destination_port == destination_port
            && self
                .source_port
                .as_ref()
                .is_none_or(|port| source_port != 0 && port.load(Ordering::Relaxed) == source_port)
        {
            self.seen.store(true, Ordering::Relaxed);
        }
    }
}

struct WitnessDevice<D> {
    device: D,
    flows: Arc<[IngressFlow; 2]>,
}

impl<D: PacketIo> PacketIo for WitnessDevice<D> {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        let packet = self.device.receive()?;
        if let Some((protocol, source_port, destination_port)) =
            packet.as_deref().and_then(service_ingress_ports)
        {
            for flow in self.flows.iter() {
                flow.observe(protocol, source_port, destination_port);
            }
        }
        Ok(packet)
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.device.send_ip(packet)
    }

    fn send_stack(&self, packet: &mut [u8], segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        self.device.send_stack(packet, segment_size)
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        self.device.max_ipv4_tcp_segmented_packet()
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        self.device.wait(wake, delay)
    }
}

fn service_ingress_ports(packet: &[u8]) -> Option<(IpProtocol, u16, u16)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.version() != 4
        || ip.src_addr() != SERVICE_SOURCE
        || ip.dst_addr() != SERVICE_TARGET
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    transport_ports(ip.next_header(), ip.payload())
}

fn transport_ports(protocol: IpProtocol, payload: &[u8]) -> Option<(IpProtocol, u16, u16)> {
    match protocol {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            Some((protocol, tcp.src_port(), tcp.dst_port()))
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            Some((protocol, udp.src_port(), udp.dst_port()))
        }
        _ => None,
    }
}

#[tokio::test]
#[ignore = "requires an elevated Windows terminal for Wintun and IP Helper route changes"]
async fn managed_capture_installs_and_removes_a_specific_windows_route() -> anyhow::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let configs = managed_configs()?;
    let clock = Arc::default();
    let factory = standalone_factory(&resources, &clock);
    let (mut session, tun) = prepare_managed(configs, &factory).await?;
    let target = "198.51.100.211".parse().unwrap();
    let before = routes::best_interface(target).ok();
    let index = Some(attach_capture(&mut session)?);
    assert_ne!(routes::best_interface(target).ok(), index);
    let mut relay = start_managed_stack(&session, tun, &factory, None).await?;
    session.activate().await?;
    assert_eq!(routes::best_interface(target).ok(), index);
    session.deactivate().await?;
    assert_eq!(routes::best_interface(target).ok(), before);
    relay.request_stop();
    timeout(TEST_TIMEOUT, relay.wait()).await???;
    session.close().await?;
    Ok(())
}

fn attach_capture(session: &mut Session) -> io::Result<NonZeroU32> {
    let device = WindowsPacketIo::open_for_test(session.spec.device.clone())?;
    let capture = Capture::from_device(device, false)?;
    let index = capture.index();
    session.set_capture(NetworkCapture::Local(capture));
    Ok(index)
}
fn managed_configs() -> io::Result<Vec<Config>> {
    let config = serde_json::json!({
        "version":1,
        "inbounds":{"test":{
            "tun":{
                "device_name":format!("BlazeCore-Managed-{}", std::process::id()),
                "auto_route":true,"auto_dns":false,"addresses":["192.0.2.181/30"],
                "route_address":["198.51.100.211/32"],"bootstrap_dns":["203.0.113.53:53"]
            },"routing":"block"
        }},
        "routing":{"block":{"default":{"type":"reject"}}}
    });
    crate::config::load_config_str(&config.to_string())
}
async fn prepare_managed(
    configs: Vec<Config>,
    factory: &ClientTransportFactory<'_>,
) -> anyhow::Result<(Session, ResolvedTunConfig)> {
    let session = Session::prepare(&configs, factory).await?.unwrap();
    let config = crate::config::compile_configs(configs)
        .await?
        .configs
        .remove(0);
    let ResolvedConfig::TunServer(tun) = config else {
        panic!("expected a TUN config")
    };
    Ok((session, tun))
}

#[tokio::test]
#[ignore = "requires BlazeCoreTun installed for the current non-elevated Windows user"]
async fn service_capture_relays_tcp_udp_and_cleans_up_for_an_ordinary_user() -> anyhow::Result<()> {
    assert!(
        !token::is_elevated()?,
        "use a normal Windows terminal for service acceptance"
    );
    assert!(
        broker::running_pid()?.is_some(),
        "install and start BlazeCoreTun for the current user first"
    );
    for graceful in [true, false] {
        accept_service_session(graceful).await?;
    }
    Ok(())
}

async fn accept_service_session(graceful: bool) -> anyhow::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (tcp, udp) = bind_targets().await?;
    let clock = Arc::default();
    let factory = standalone_factory(&resources, &clock);
    let mut session = service_session(&factory).await?;
    let (index, before) = service_route(&session)?;
    let flows = Arc::new([
        IngressFlow::new(IpProtocol::Tcp, tcp.local_addr()?.port(), None),
        IngressFlow::new(IpProtocol::Udp, udp.local_addr()?.port(), None),
    ]);
    let relay = start_service_stack(&session, &factory, Arc::clone(&flows)).await?;
    activate_service(&mut session, index).await?;
    let traffic = check_roundtrips(tcp, udp, SERVICE_TARGET).await;
    release_service(session, relay, index, before, graceful).await?;
    report_traffic(traffic, &flows)
}
async fn bind_targets() -> anyhow::Result<(TcpListener, UdpSocket)> {
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind TCP target listener on loopback")?;
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("bind UDP target socket on loopback")?;
    Ok((tcp, udp))
}
fn service_route(session: &Session) -> anyhow::Result<(NonZeroU32, Option<NonZeroU32>)> {
    let Some(NetworkCapture::Service(client)) = session.capture.as_ref() else {
        anyhow::bail!("the process did not connect to the Windows TUN service");
    };
    let index = client.index();
    let target = SERVICE_TARGET.into();
    let before = routes::best_interface(target).ok();
    assert_ne!(before, Some(index), "routes must wait for stack readiness");
    Ok((index, before))
}
async fn activate_service(session: &mut Session, index: NonZeroU32) -> anyhow::Result<()> {
    session
        .activate()
        .await
        .context("activate service /32 route")?;
    assert_eq!(routes::best_interface(SERVICE_TARGET.into())?, index);
    Ok(())
}
async fn release_service(
    mut session: Session,
    relay: TunTask,
    index: NonZeroU32,
    before: Option<NonZeroU32>,
    graceful: bool,
) -> anyhow::Result<()> {
    let target = SERVICE_TARGET.into();
    if graceful {
        session.deactivate().await?;
        assert_eq!(routes::best_interface(target).ok(), before);
    }
    // Dropping the control channel also models an unexpected exit of the core process.
    drop(session);
    assert!(timeout(TEST_TIMEOUT, relay.wait()).await??.is_err());
    timeout(TEST_TIMEOUT, wait_for_removal(index)).await??;
    assert_eq!(routes::best_interface(target).ok(), before);
    Ok(())
}
async fn wait_for_removal(index: NonZeroU32) -> io::Result<()> {
    while interface_exists(index)? {
        sleep(Duration::from_millis(50)).await;
    }
    Ok::<_, io::Error>(())
}
fn report_traffic(traffic: anyhow::Result<()>, flows: &[IngressFlow; 2]) -> anyhow::Result<()> {
    traffic.with_context(|| {
        format!(
            "client PacketIo ingress observed (TCP={}, UDP={}; early TCP error may cancel UDP)",
            flows[0].seen(),
            flows[1].seen()
        )
    })?;
    Ok(())
}

fn standalone_factory<'a>(
    resources: &'a Arc<crate::resources::ResourceScope>,
    clock: &'a Arc<crate::clock::RuntimeClock>,
) -> ClientTransportFactory<'a> {
    ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        clock,
        &EgressSockets::Standalone,
    )
}

async fn service_session(factory: &ClientTransportFactory<'_>) -> anyhow::Result<Session> {
    let configs = service_configs(LOOPBACK_RELAY)?;
    let mut session = Session::prepare(&configs, factory)
        .await?
        .ok_or_else(|| io::Error::other("missing managed Windows TUN test configuration"))?;
    session.prepare_network().await?;
    Ok(session)
}

async fn start_service_stack(
    session: &Session,
    factory: &ClientTransportFactory<'_>,
    flows: Arc<[IngressFlow; 2]>,
) -> anyhow::Result<TunTask> {
    let config = crate::config::compile_configs(service_configs(LOOPBACK_RELAY)?)
        .await?
        .configs
        .remove(0);
    let ResolvedConfig::TunServer(tun) = config else {
        anyhow::bail!("expected managed Windows TUN test configuration");
    };
    Ok(start_managed_stack(session, tun, factory, Some(flows)).await?)
}

async fn start_managed_stack(
    session: &Session,
    tun: ResolvedTunConfig,
    initial: &ClientTransportFactory<'_>,
    flows: Option<Arc<[IngressFlow; 2]>>,
) -> io::Result<TunTask> {
    let egress = session.egress();
    let factory = ClientTransportFactory::new(
        initial.resources(),
        initial.workers(),
        initial.clock(),
        &egress,
    );
    let device = session
        .device()
        .expect("opened capture has a packet device");
    let resolver = crate::dns::scoped_native_resolver(&factory);
    match (device, flows) {
        (WindowsTunDevice::Service(device), Some(flows)) => {
            start_windows_tun(tun, resolver, WitnessDevice { device, flows }, &factory).await
        }
        (device, _) => device.start_for_workers(tun, resolver, &factory).await,
    }
}

pub(super) fn service_configs(echo: SocketAddr) -> io::Result<Vec<Config>> {
    let target = format!("{SERVICE_TARGET}/32");
    let config = serde_json::json!({
        "version":1,
        "inbounds":{"service":{
            "tun":{"auto_route":true,"auto_dns":false,"addresses":["192.0.2.201/30"],
                   "route_address":[target],"bootstrap_dns":["203.0.113.53:53"]},
            "routing":"main"
        }},
        "routing":{"main":{
            "rules":[{"match":target,"action":{"type":"route","target":"direct","override_address":echo}}],
            "default":{"type":"reject"}
        }}
    });
    crate::config::load_config_str(&config.to_string())
}

#[test]
fn service_acceptance_config_captures_only_the_test_target() {
    let config = service_configs(LOOPBACK_RELAY).unwrap();
    let spec = Spec::from_configs(&config).unwrap().unwrap();
    assert_eq!(
        spec.routes,
        [format!("{SERVICE_TARGET}/32").parse().unwrap()]
    );
    assert!(
        !spec
            .device
            .networks
            .iter()
            .any(|network| network.contains(SERVICE_TARGET.into()))
    );
    assert!(spec.dns.is_empty());
}

fn interface_exists(index: NonZeroU32) -> io::Result<bool> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index.get(),
        ..Default::default()
    };
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => Ok(false),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}
