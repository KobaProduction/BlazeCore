use super::*;
use crate::resources::ResourceScope;
use crate::tcp::tcp_client_handler_factory::create_test_selector;
use etherparse::PacketBuilder;
use futures::FutureExt;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, UdpPacket};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::panic::AssertUnwindSafe;
use std::time::Duration;
use tokio::net::{UdpSocket, UnixDatagram as AsyncDatagram};
use tokio::task::JoinSet;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::rules::{Compiler, Expression};

type Tasks = JoinSet<std::io::Result<()>>;
type Outcome = std::thread::Result<Result<(), tokio::time::error::Elapsed>>;
#[tokio::test]
async fn raw_fd_udp_protocol_routes_and_media_stays_on_selected_outbound() {
    timeout(TEST_TIMEOUT, route_media()).await.unwrap();
}
async fn route_media() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = AsyncDatagram::from_std(wire).unwrap();
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let calls = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let selector = media_selector(&calls, &ordinary, &resolver, &resources);
    let (shutdown, shutdown_rx) = oneshot::channel();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        run_tun_server(config, selector, resolver, shutdown_rx, &resources).await
    }));
    check_media(&wire, &calls, &ordinary).await;
    shutdown.send(()).unwrap();
    server.await.unwrap().unwrap();
}
fn media_selector(
    calls: &UdpSocket,
    ordinary: &UdpSocket,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<ClientProxySelector> {
    let mut compiler = Compiler::default();
    let mut rules = Vec::new();
    for (condition, socket) in [
        (
            serde_json::json!({"all": [{"network": "udp"}, {"protocol": ["stun", "dtls"]}]}),
            calls,
        ),
        (serde_json::json!({"network": "udp"}), ordinary),
    ] {
        let expression = Expression::from_config(condition).unwrap();
        let compiled = compiler.compile(expression).unwrap();
        let action = allow_socket(socket, resolver, resources);
        rules.push(ConnectRule::compiled(compiled, false, action));
    }
    Arc::new(ClientProxySelector::with_options(rules, true))
}
fn allow_socket(
    socket: &UdpSocket,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> ConnectAction {
    ConnectAction::new_allow(
        Some(crate::address::NetLocation::from_ip_addr(
            "127.0.0.1".parse().unwrap(),
            socket.local_addr().unwrap().port(),
        )),
        crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), resources),
    )
}
async fn check_media(wire: &AsyncDatagram, calls: &UdpSocket, ordinary: &UdpSocket) {
    let target = "192.0.2.1:443".parse().unwrap();
    for (port, initial, socket) in [
        (12001, crate::sniff::udp::tests::stun_packet(), calls),
        (12002, crate::sniff::udp::tests::dtls_packet(), calls),
        (12003, b"unknown".to_vec(), ordinary),
    ] {
        let source = SocketAddr::from(([10, 23, 0, 2], port));
        check_flow(wire, source, target, initial, socket).await;
    }
}
async fn check_flow(
    wire: &AsyncDatagram,
    source: SocketAddr,
    target: SocketAddr,
    initial: Vec<u8>,
    socket: &UdpSocket,
) {
    let mut mapped = None;
    for payload in [initial.as_slice(), b"media", b""] {
        wire.send(&request(source, target, payload, false))
            .await
            .unwrap();
        let mut received = [0; 4096];
        let (n, peer) = socket.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..n], payload);
        assert_eq!(*mapped.get_or_insert(peer), peer);
        socket.send_to(payload, peer).await.unwrap();
        let n = wire.recv(&mut received).await.unwrap();
        check_reply(&received[..n], target, source, payload, false);
    }
}

fn packet_information(ipv6: bool) -> [u8; 4] {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let protocol = if ipv6 { libc::AF_INET6 } else { libc::AF_INET } as u32;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let protocol: u32 = if ipv6 { 0x86dd } else { 0x0800 };
    protocol.to_be_bytes()
}

fn request(src: SocketAddr, dst: SocketAddr, payload: &[u8], framed: bool) -> Vec<u8> {
    let builder = match (src.ip(), dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => PacketBuilder::ipv4(src.octets(), dst.octets(), 64),
        (IpAddr::V6(src), IpAddr::V6(dst)) => PacketBuilder::ipv6(src.octets(), dst.octets(), 64),
        _ => unreachable!(),
    }
    .udp(src.port(), dst.port());
    let mut packet = Vec::new();
    if framed {
        packet.extend_from_slice(&packet_information(src.is_ipv6()));
    }
    builder.write(&mut packet, payload).unwrap();
    packet
}

fn check_reply(packet: &[u8], src: SocketAddr, dst: SocketAddr, payload: &[u8], framed: bool) {
    let packet = if framed {
        assert_eq!(&packet[..4], packet_information(src.is_ipv6()));
        &packet[4..]
    } else {
        packet
    };
    let (udp_bytes, source, destination) = if src.is_ipv6() {
        ipv6_reply_payload(packet, src, dst, payload.len())
    } else {
        ipv4_reply_payload(packet, src, dst, payload.len())
    };
    let udp = UdpPacket::new_checked(udp_bytes).unwrap();
    assert_eq!(udp.src_port(), src.port());
    assert_eq!(udp.dst_port(), dst.port());
    assert_eq!(usize::from(udp.len()), payload.len() + 8);
    assert_ne!(udp.checksum(), 0);
    assert!(udp.verify_checksum(&source, &destination));
    assert_eq!(udp.payload(), payload);
}

fn ipv6_reply_payload(
    packet: &[u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload_len: usize,
) -> (&[u8], IpAddress, IpAddress) {
    assert_eq!(packet[0] >> 4, 6);
    let ip = Ipv6Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    assert_eq!(usize::from(ip.payload_len()) + 40, packet.len());
    assert_eq!(usize::from(ip.payload_len()), payload_len + 8);
    assert_eq!(IpAddr::V6(ip.src_addr()), src.ip());
    assert_eq!(IpAddr::V6(ip.dst_addr()), dst.ip());
    (
        &packet[40..],
        IpAddress::from(ip.src_addr()),
        IpAddress::from(ip.dst_addr()),
    )
}

fn ipv4_reply_payload(
    packet: &[u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload_len: usize,
) -> (&[u8], IpAddress, IpAddress) {
    assert_eq!(packet[0] >> 4, 4);
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    assert!(ip.verify_checksum());
    assert_eq!(usize::from(ip.total_len()), packet.len());
    assert_eq!(packet.len(), usize::from(ip.header_len()) + 8 + payload_len);
    assert_eq!(IpAddr::V4(ip.src_addr()), src.ip());
    assert_eq!(IpAddr::V4(ip.dst_addr()), dst.ip());
    (
        &packet[usize::from(ip.header_len())..],
        IpAddress::from(ip.src_addr()),
        IpAddress::from(ip.dst_addr()),
    )
}

fn spawn_server(
    config: TunServerConfig,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
) -> (oneshot::Sender<()>, Tasks) {
    let selector = Arc::new(
        create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            &resources,
        )
        .unwrap(),
    );
    let (shutdown, shutdown_rx) = oneshot::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        run_tun_server(config, selector, resolver, shutdown_rx, &resources).await
    });
    (shutdown, tasks)
}
struct Network {
    source_ip: IpAddr,
    target_ip: IpAddr,
    framed: bool,
}
impl Network {
    fn new(source_ip: IpAddr, framed: bool) -> Self {
        let ipv6 = source_ip.is_ipv6();
        let target_ip = if ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        Self {
            source_ip,
            target_ip,
            framed,
        }
    }
    async fn exercise(&self, wire: &AsyncDatagram) {
        let ipv6 = self.target_ip.is_ipv6();
        let bind = if ipv6 { "[::]:0" } else { "0.0.0.0:0" };
        let destinations = [
            UdpSocket::bind(bind).await.unwrap(),
            UdpSocket::bind(bind).await.unwrap(),
        ];
        for round in 0..3u8 {
            for port in [12001, 12002] {
                let source = SocketAddr::new(self.source_ip, port);
                for destination in &destinations {
                    self.exchange(wire, source, destination, round).await;
                }
            }
        }
    }
    async fn exchange(
        &self,
        wire: &AsyncDatagram,
        source: SocketAddr,
        destination: &UdpSocket,
        round: u8,
    ) {
        let target = SocketAddr::new(self.target_ip, destination.local_addr().unwrap().port());
        for size in [0, 1, 31, 256, 1200] {
            let payload: Vec<u8> = (0..size)
                .map(|index| (index as u8).wrapping_mul(37).wrapping_add(round))
                .collect();
            let input = request(source, target, &payload, self.framed);
            assert_eq!(wire.send(&input).await.unwrap(), input.len());
            let reply = echo(destination, &payload, self.target_ip.is_ipv6()).await;
            let mut packet = [0; 2048];
            let length = wire.recv(&mut packet).await.unwrap();
            check_reply(&packet[..length], target, source, &reply, self.framed);
        }
    }
}
async fn echo(destination: &UdpSocket, payload: &[u8], ipv6: bool) -> Vec<u8> {
    let mut received = [0; 2048];
    let (length, sender) = destination.recv_from(&mut received).await.unwrap();
    assert_eq!(sender.is_ipv6(), ipv6);
    assert_eq!(&received[..length], payload);

    let reply: Vec<u8> = payload.iter().map(|byte| byte ^ 0x5a).collect();
    assert_eq!(
        destination.send_to(&reply, sender).await.unwrap(),
        reply.len()
    );
    reply
}

async fn roundtrips(source: IpAddr, framed: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = AsyncDatagram::from_std(wire).unwrap();
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false)
        .packet_information(framed);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let (shutdown, tasks) = spawn_server(config, resolver, resources);
    let network = Network::new(source, framed);
    let exchange = timeout(TEST_TIMEOUT, network.exercise(&wire));
    let outcome = AssertUnwindSafe(exchange).catch_unwind().await;
    let _ = shutdown.send(());
    finish(&wire, &tun, tasks, outcome).await;
}
async fn finish(wire: &AsyncDatagram, tun: &UnixDatagram, mut tasks: Tasks, outcome: Outcome) {
    let stopped = timeout(TEST_TIMEOUT, tasks.join_next()).await;
    // A rescue packet is allowed only after the liveness check has failed.
    if stopped.is_err() {
        let _ = wire.send(&[0]).await;
        let _ = timeout(TEST_TIMEOUT, tasks.join_next()).await;
    }
    match outcome {
        Ok(result) => result.expect("raw-FD UDP pipeline stalled"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    stopped
        .expect("TUN shutdown stalled")
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
    assert!(tasks.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_fd_ipv4_udp_roundtrips() {
    roundtrips("10.23.0.2".parse().unwrap(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_fd_ipv6_udp_roundtrips() {
    roundtrips("fd12:3456::2".parse().unwrap(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn framed_raw_fd_ipv4_udp_roundtrips() {
    roundtrips("10.23.0.2".parse().unwrap(), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn framed_raw_fd_ipv6_udp_roundtrips() {
    roundtrips("fd12:3456::2".parse().unwrap(), true).await;
}

mod fake_dns;
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_fd_fake_dns_and_restored_application_udp_preserve_sources() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = AsyncDatagram::from_std(wire).unwrap();
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false);
    let (shutdown, mut tasks) = spawn_server(config, fake_dns::resolver(), resources);
    let exchange = timeout(TEST_TIMEOUT, fake_dns::exchange(&wire));
    let outcome = AssertUnwindSafe(exchange).catch_unwind().await;
    let _ = shutdown.send(());
    let stopped = timeout(TEST_TIMEOUT, tasks.join_next()).await.unwrap();
    stopped.unwrap().unwrap().unwrap();
    match outcome {
        Ok(result) => result.expect("Fake DNS raw-FD pipeline stalled"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert!(unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0);
}
