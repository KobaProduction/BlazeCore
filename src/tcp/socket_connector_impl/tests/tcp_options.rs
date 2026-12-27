use super::*;
async fn native_tcp_hop_limit(
    connector: &SocketConnectorImpl,
    listener: &tokio::net::TcpListener,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) -> u32 {
    let TransportConfig::Tcp(options) = &connector.transport else {
        unreachable!("the fixture configures Direct TCP");
    };
    let (socket, (_, peer)) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tokio::try_join!(
            connector.connect_native_tcp(resolver, target, options),
            listener.accept()
        )
    })
    .await
    .expect("native TCP hop limit connection timed out")
    .unwrap();
    let upstream = listener.local_addr().unwrap();
    assert_eq!(peer.ip(), upstream.ip());
    assert_eq!(socket.peer_addr().unwrap(), upstream);
    socket_hop_limit(&(&socket).into(), upstream.is_ipv6())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_tcp_notsent_lowat_sets_native_value_before_connect() {
    let ordinary = tokio::net::TcpSocket::new_v4().unwrap();
    let ordinary_native = socket2::SockRef::from(&ordinary);
    let initial = ordinary_native.tcp_notsent_lowat().unwrap();
    set_tcp_notsent_lowat(&ordinary, None).unwrap();
    assert_eq!(ordinary_native.tcp_notsent_lowat().unwrap(), initial);

    let selected = tokio::net::TcpSocket::new_v4().unwrap();
    let selected_native = socket2::SockRef::from(&selected);
    let user_timeout = selected_native.tcp_user_timeout().unwrap();
    set_tcp_notsent_lowat(&selected, NonZeroU32::new(8192)).unwrap();
    assert_eq!(selected_native.tcp_notsent_lowat().unwrap(), 8192);
    assert_eq!(selected_native.tcp_user_timeout().unwrap(), user_timeout);
}

#[cfg(target_os = "linux")]
fn timeout_connectors() -> [(SocketConnectorImpl, Option<Duration>); 2] {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut config = ResolvedClientConfig::default();
    let ordinary = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
    let ResolvedClientProxyConfig::Direct {
        tcp_user_timeout_ms,
        ..
    } = &mut config.protocol
    else {
        unreachable!("the fixture configures Direct");
    };
    *tcp_user_timeout_ms = Some(TcpUserTimeout::from_millis(2345).unwrap());
    let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
    [
        (ordinary, None),
        (selected, Some(Duration::from_millis(2345))),
    ]
}
#[cfg(target_os = "linux")]
async fn check_timeout(
    connector: SocketConnectorImpl,
    expected: Option<Duration>,
    listener: &tokio::net::TcpListener,
) {
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let peer = listener.local_addr().unwrap();
    let target = ResolvedLocation::from(NetLocation::from_ip_addr(peer.ip(), peer.port()));
    let TransportConfig::Tcp(options) = &connector.transport else {
        unreachable!("the fixture configures Direct TCP");
    };
    let (outbound, (inbound, _)) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(
            connector.connect_native_tcp(&resolver, &target, options),
            listener.accept(),
        )
    })
    .await
    .expect("native TCP user timeout connection timed out")
    .unwrap();
    assert_eq!(user_timeout(&outbound), expected);
    assert_eq!(user_timeout(&inbound), None);
}
#[cfg(target_os = "linux")]
fn user_timeout(socket: &tokio::net::TcpStream) -> Option<Duration> {
    socket2::SockRef::from(socket).tcp_user_timeout().unwrap()
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_tcp_user_timeout_applies_to_outbound_socket_only() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (connector, expected) in timeout_connectors() {
        check_timeout(connector, expected, &listener).await;
    }
}
fn tcp_limit(limit: u8, resources: &Arc<ResourceScope>) -> SocketConnectorImpl {
    let mut config = ResolvedClientConfig::default();
    let ResolvedClientProxyConfig::Direct { tcp_hop_limit, .. } = &mut config.protocol else {
        unreachable!()
    };
    *tcp_hop_limit = NonZeroU8::new(limit);
    SocketConnectorImpl::from_config(&config, None, resources).unwrap()
}
async fn udp_options(
    connector: &SocketConnectorImpl,
    resolver: &Arc<dyn Resolver>,
    target: ResolvedLocation,
    peer: SocketAddr,
) -> (u32, u32) {
    let stream = connector
        .open_direct_udp(resolver, target, DirectUdpMode::Unrestricted)
        .await
        .unwrap();
    let UdpSocketState::Open { socket, .. } = stream.socket else {
        unreachable!("ordinary UDP opens an eager socket")
    };
    udp_socket_options((&socket).into(), peer)
}
async fn check_hop(
    host: &str,
    mapped: bool,
    resources: &Arc<ResourceScope>,
    resolver: &Arc<dyn Resolver>,
) {
    let listener = tokio::net::TcpListener::bind((host, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let location = NetLocation::from_ip_addr(origin.ip(), origin.port());
    let baseline = ResolvedLocation::from(location.clone());
    let ordinary = SocketConnectorImpl::new_tcp(None, true);
    let original_limit = native_tcp_hop_limit(&ordinary, &listener, resolver, &baseline).await;
    let limit = if original_limit == 37 { 41 } else { 37 };
    let selected = tcp_limit(limit, resources);
    let peer = mapped_peer(origin, mapped);
    let target = ResolvedLocation::with_resolved(location, peer);
    assert_eq!(
        native_tcp_hop_limit(&selected, &listener, resolver, &target).await,
        u32::from(limit),
    );
    let initial = udp_options(&ordinary, resolver, target.clone(), peer).await;
    let actual = udp_options(&selected, resolver, target, peer).await;
    assert_eq!(initial, actual);
}
#[tokio::test]
async fn direct_tcp_hop_limit_applies_to_native_and_mapped_peers_without_affecting_udp() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    for (host, mapped) in [("127.0.0.1", false), ("::1", false), ("127.0.0.1", true)] {
        check_hop(host, mapped, &resources, &resolver).await;
    }
}
