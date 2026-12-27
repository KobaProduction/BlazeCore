use super::*;
use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
#[cfg(target_os = "linux")]
use libc::{IP_PMTUDISC_DO, IP_PMTUDISC_DONT};
use std::future::poll_fn;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{IP_PMTUDISC_DO, IP_PMTUDISC_DONT};

#[cfg(target_os = "linux")]
fn udp_path_mtu_mode(socket: &impl std::os::fd::AsRawFd, peer: SocketAddr) -> u32 {
    let (level, option) = if peer.ip().to_canonical().is_ipv6() {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    };
    read_mtu(socket, level, option)
}
#[cfg(target_os = "linux")]
fn read_mtu(socket: &impl std::os::fd::AsRawFd, level: i32, option: i32) -> u32 {
    let mut mode: libc::c_int = 0;
    let expected_len = std::mem::size_of_val(&mode) as libc::socklen_t;
    let mut len = expected_len;
    // The socket and initialized output storage live through getsockopt.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_mut(&mut mode).cast(),
            &mut len,
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    assert_eq!(len, expected_len);
    u32::try_from(mode).unwrap()
}

#[cfg(windows)]
fn udp_path_mtu_mode(socket: &impl std::os::windows::io::AsRawSocket, peer: SocketAddr) -> u32 {
    use windows_sys::Win32::Networking::WinSock::{
        IP_MTU_DISCOVER, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU_DISCOVER,
    };
    let (level, option) = if peer.ip().to_canonical().is_ipv6() {
        (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
    } else {
        (IPPROTO_IP, IP_MTU_DISCOVER)
    };
    read_mtu(socket, level, option)
}
#[cfg(windows)]
fn read_mtu(socket: &impl std::os::windows::io::AsRawSocket, level: i32, option: i32) -> u32 {
    use windows_sys::Win32::Networking::WinSock::{SOCKET, WSAGetLastError, getsockopt};
    let mut mode = 0u32;
    let expected_len = std::mem::size_of_val(&mode) as i32;
    let mut len = expected_len;
    // The socket and initialized DWORD live through getsockopt.
    let result = unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            std::ptr::from_mut(&mut mode).cast(),
            &mut len,
        )
    };
    let error = || io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
    assert_eq!(result, 0, "{}", error());
    assert_eq!(len, expected_len);
    mode
}

fn local_address(stream: &UnconnectedUdpSocket) -> SocketAddr {
    let UdpSocketState::Open { socket, .. } = &stream.socket else {
        panic!("a successful write must use one native UDP socket");
    };
    let local = socket.local_addr().unwrap();
    assert_eq!(local.is_ipv6(), stream.destination.is_ipv6());
    local
}
async fn direct_udp_round_trip(origin: &UdpSocket, stream: &mut UnconnectedUdpSocket) {
    let request = [0x46; 32];
    let mut bytes = [0; 64];
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, &request))
        .await
        .unwrap();
    let local = local_address(stream);
    let (len, peer) = origin.recv_from(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..len], request.as_slice());
    assert_eq!(
        peer,
        SocketAddr::new(origin.local_addr().unwrap().ip(), local.port())
    );
    origin.send_to(b"df reply", peer).await.unwrap();
    let mut reply = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut reply))
        .await
        .unwrap();
    assert_eq!(reply.filled(), b"df reply");
}

async fn assert_direct_udp_socket_options(
    origin: &UdpSocket,
    mut stream: UnconnectedUdpSocket,
    mode: DirectUdpMode,
    expected: (u32, u32),
) {
    assert_eq!(
        matches!(stream.socket, UdpSocketState::Deferred { .. }),
        matches!(mode, DirectUdpMode::DeferredPeerOnly),
    );
    if let UdpSocketState::Open { socket, .. } = &stream.socket {
        assert_eq!(
            udp_socket_options(socket.into(), stream.destination),
            expected
        );
    }
    direct_udp_round_trip(origin, &mut stream).await;
    let UdpSocketState::Open { socket, .. } = &stream.socket else {
        unreachable!("the first successful datagram opens the socket");
    };
    assert_eq!(
        udp_socket_options(socket.into(), stream.destination),
        expected
    );
}

pub(super) fn udp_socket_options(socket: socket2::SockRef<'_>, peer: SocketAddr) -> (u32, u32) {
    (
        udp_path_mtu_mode(&*socket, peer),
        socket_hop_limit(&socket, peer.ip().to_canonical().is_ipv6()),
    )
}

fn baseline(peer: SocketAddr) -> (u32, u32) {
    let baseline = socket2::Socket::new(
        socket2::Domain::for_address(peer),
        socket2::Type::DGRAM,
        None,
    )
    .unwrap();
    if peer.is_ipv6() {
        baseline.set_only_v6(false).unwrap();
    }
    udp_socket_options((&baseline).into(), peer)
}

fn udp_config(
    fragmentation: UdpFragmentation,
    limit: u8,
    count: Option<NonZeroU16>,
) -> ResolvedClientConfig {
    let mut config = ResolvedClientConfig::default();
    let ResolvedClientProxyConfig::Direct {
        udp_hop_limit,
        udp_hop_limit_datagrams,
        udp_dont_fragment,
        udp_allow_ipv4_fragmentation,
        ip_family,
        ..
    } = &mut config.protocol
    else {
        unreachable!()
    };
    *udp_hop_limit = NonZeroU8::new(limit);
    *udp_hop_limit_datagrams = count;
    *udp_dont_fragment = matches!(fragmentation, UdpFragmentation::Prohibit);
    *udp_allow_ipv4_fragmentation = matches!(fragmentation, UdpFragmentation::AllowIpv4);
    if *udp_allow_ipv4_fragmentation {
        *ip_family = Some(DirectIpFamily::Ipv4Only);
    }
    config
}
async fn check_options(
    origin: &UdpSocket,
    peer: SocketAddr,
    connector: &SocketConnectorImpl,
    mode: DirectUdpMode,
    expected: (u32, u32),
) {
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let destination = origin.local_addr().unwrap();
    let target = ResolvedLocation::with_resolved(
        NetLocation::from_ip_addr(destination.ip(), destination.port()),
        peer,
    );
    let stream = connector
        .open_direct_udp(&resolver, target, mode)
        .await
        .unwrap();
    assert_eq!(stream.destination, peer);
    assert_direct_udp_socket_options(origin, stream, mode, expected).await;
}
async fn check_modes(
    origin: &UdpSocket,
    peer: SocketAddr,
    connector: &SocketConnectorImpl,
    mtu: u32,
) {
    for mode in [DirectUdpMode::Unrestricted, DirectUdpMode::DeferredPeerOnly] {
        check_options(origin, peer, connector, mode, (mtu, 37)).await;
    }
}

async fn check_native(
    origin: UdpSocket,
    peer: SocketAddr,
    ordinary: &SocketConnectorImpl,
    selected: &SocketConnectorImpl,
) {
    let baseline = baseline(peer);
    tokio::time::timeout(Duration::from_secs(3), async {
        check_options(
            &origin,
            peer,
            ordinary,
            DirectUdpMode::Unrestricted,
            baseline,
        )
        .await;
        check_modes(&origin, peer, selected, IP_PMTUDISC_DO as u32).await;
    })
    .await
    .expect("native UDP socket-local options loopback exchange timed out");
}
#[tokio::test]
async fn direct_udp_options_apply_to_native_eager_and_deferred_sockets() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let ordinary =
        SocketConnectorImpl::from_config(&ResolvedClientConfig::default(), None, &resources)
            .unwrap();
    let config = udp_config(UdpFragmentation::Prohibit, 37, None);
    let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
    for (origin_ip, mapped) in [("127.0.0.1", false), ("::1", false), ("127.0.0.1", true)] {
        let origin = UdpSocket::bind((origin_ip, 0)).await.unwrap();
        let destination = origin.local_addr().unwrap();
        let peer = mapped_peer(destination, mapped);
        check_native(origin, peer, &ordinary, &selected).await;
    }
}

async fn ipv4_origin() -> (UdpSocket, SocketAddr, SocketAddr) {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(address) = origin.local_addr().unwrap() else {
        unreachable!("origin uses IPv4");
    };
    let mapped = SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port());
    (origin, SocketAddr::V4(address), mapped)
}
#[tokio::test]
async fn direct_udp_allows_native_ipv4_fragmentation_in_eager_and_deferred_modes() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = udp_config(UdpFragmentation::AllowIpv4, 37, None);
    let connector = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
    let (origin, native, mapped) = ipv4_origin().await;
    tokio::time::timeout(Duration::from_secs(3), async {
        for peer in [native, mapped] {
            check_modes(&origin, peer, &connector, IP_PMTUDISC_DONT as u32).await;
        }
    })
    .await
    .expect("native UDP socket-local options loopback exchange timed out");
}

async fn check_padding(
    connector: &SocketConnectorImpl,
    origin: &UdpSocket,
    peer: SocketAddr,
    mode: DirectUdpMode,
) {
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let address = origin.local_addr().unwrap();
    let location = NetLocation::from_ip_addr(address.ip(), address.port());
    let target = ResolvedLocation::with_resolved(location, peer);
    let mut stream = connector
        .open_direct_udp(&resolver, target, mode)
        .await
        .unwrap();
    if let UdpSocketState::Open { socket, .. } = &stream.socket {
        assert_eq!(udp_ipv4_options::readback(socket).unwrap(), [1; 8]);
    }
    direct_udp_round_trip(origin, &mut stream).await;
    let UdpSocketState::Open { socket, .. } = &stream.socket else {
        panic!("the first permitted write must open the native socket");
    };
    assert_eq!(udp_ipv4_options::readback(socket).unwrap(), [1; 8]);
    assert_eq!(udp_path_mtu_mode(socket, peer), IP_PMTUDISC_DO as u32);
}
#[tokio::test]
async fn direct_udp_ipv4_option_padding_uses_existing_native_socket() {
    let mut connector = SocketConnectorImpl::new_tcp(None, true);
    connector.direct_udp_options.ipv4_option_padding = Ipv4OptionPadding::from_bytes(8);
    connector.direct_udp_options.fragmentation = UdpFragmentation::Prohibit;
    assert!(
        connector
            .direct_udp_options
            .check_peer("[::1]:53".parse().unwrap())
            .is_err()
    );
    let (origin, native, mapped) = ipv4_origin().await;
    tokio::time::timeout(Duration::from_secs(3), async {
        check_padding(&connector, &origin, native, DirectUdpMode::Unrestricted).await;
        check_padding(&connector, &origin, mapped, DirectUdpMode::DeferredPeerOnly).await;
    })
    .await
    .expect("native IPv4 options loopback exchange timed out");
}

fn direct_udp_hop_state(stream: &UnconnectedUdpSocket) -> (u32, Option<u16>) {
    let UdpSocketState::Open { socket, hop } = &stream.socket else {
        panic!("an attempted write must allocate the native socket");
    };
    (
        socket_hop_limit(
            &socket.into(),
            stream.destination.ip().to_canonical().is_ipv6(),
        ),
        hop.as_ref().map(|limit| limit.remaining),
    )
}

async fn restore(
    origin: &UdpSocket,
    mut stream: UnconnectedUdpSocket,
    configured: u8,
    default_hops: u32,
) {
    let oversized = vec![0u8; 65536];
    assert!(
        poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, &oversized))
            .await
            .is_err()
    );
    assert_eq!(
        direct_udp_hop_state(&stream),
        (u32::from(configured), Some(1))
    );
    direct_udp_round_trip(origin, &mut stream).await;
    assert_eq!(
        direct_udp_hop_state(&stream),
        (u32::from(configured), Some(0))
    );
    direct_udp_round_trip(origin, &mut stream).await;
    assert_eq!(direct_udp_hop_state(&stream), (default_hops, None));
}
async fn check_restore(
    ip: &str,
    mode: DirectUdpMode,
    resources: &Arc<ResourceScope>,
    ordinary: &SocketConnectorImpl,
) {
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let origin = UdpSocket::bind((ip, 0)).await.unwrap();
    let peer = origin.local_addr().unwrap();
    let target = ResolvedLocation::from(NetLocation::from_ip_addr(peer.ip(), peer.port()));
    let baseline = ordinary
        .open_direct_udp(&resolver, target.clone(), DirectUdpMode::Unrestricted)
        .await
        .unwrap();
    let (default_hops, _) = direct_udp_hop_state(&baseline);
    let configured = if default_hops == 37 { 41 } else { 37 };
    let selected = single_datagram_limit(resources, configured);
    let open = selected.open_direct_udp(&resolver, target, mode);
    let stream = open.await.unwrap();
    let exchange = restore(&origin, stream, configured, default_hops);
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .unwrap();
}
#[tokio::test]
async fn direct_udp_hop_limit_restores_default_after_successful_datagrams() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = ResolvedClientConfig::default();
    let ordinary = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
    for (ip, mode) in [
        ("127.0.0.1", DirectUdpMode::Unrestricted),
        ("::1", DirectUdpMode::DeferredPeerOnly),
    ] {
        check_restore(ip, mode, &resources, &ordinary).await;
    }
}

fn single_datagram_limit(resources: &Arc<ResourceScope>, configured: u8) -> SocketConnectorImpl {
    let config = udp_config(UdpFragmentation::System, configured, NonZeroU16::new(1));
    SocketConnectorImpl::from_config(&config, None, resources).unwrap()
}
