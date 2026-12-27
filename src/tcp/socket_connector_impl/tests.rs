use super::*;

use crate::option_util::NoneOrOne;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::time::Instant;

#[test]
fn profiled_udp_reply_identity_includes_port_address_and_native_scope() {
    use std::net::SocketAddrV6;

    let expected = "127.0.0.1:443".parse().unwrap();
    assert!(same_udp_peer(
        "[::ffff:127.0.0.1]:443".parse().unwrap(),
        expected
    ));
    assert!(!same_udp_peer("127.0.0.1:444".parse().unwrap(), expected));
    assert!(!same_udp_peer("127.0.0.2:443".parse().unwrap(), expected));

    let ip = "fe80::1".parse().unwrap();
    let expected = SocketAddrV6::new(ip, 443, 1, 7).into();
    assert!(same_udp_peer(
        SocketAddrV6::new(ip, 443, 2, 7).into(),
        expected
    ));
    assert!(!same_udp_peer(
        SocketAddrV6::new(ip, 443, 1, 8).into(),
        expected
    ));
}
#[test]
fn shared_quic_client_endpoint_count_preserves_native_and_platform_limits() {
    assert_eq!(
        shared_quic_endpoint_count(WorkerCount::STANDALONE, false),
        1
    );
    assert_eq!(shared_quic_endpoint_count(WorkerCount::new(2), false), 2);
    assert_eq!(shared_quic_endpoint_count(WorkerCount::new(40), false), 32);
    assert_eq!(shared_quic_endpoint_count(WorkerCount::new(40), true), 1);
}

#[derive(Debug)]
struct FixedResolver(Vec<SocketAddr>);

impl Resolver for FixedResolver {
    fn resolve_location(
        &self,
        _location: &NetLocation,
    ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

async fn check_family(
    resolver: &Arc<dyn Resolver>,
    hostname: &NetLocation,
    ipv6: SocketAddr,
    mapped: SocketAddr,
    ipv4: SocketAddr,
) {
    let egress = EgressSockets::Standalone;
    let target = ResolvedLocation::from(hostname.clone());
    let v4_only = Some(DirectIpFamily::Ipv4Only);
    let candidates = egress
        .resolve_tcp_candidates(resolver, &target, v4_only)
        .await
        .unwrap();
    assert_eq!(candidates, [mapped, ipv4]);
    let selected = egress
        .resolve_direct_udp_target(resolver, &target, v4_only)
        .await
        .unwrap();
    assert_eq!(selected, mapped);
    let first = egress
        .resolve_direct_udp_target(resolver, &target, None)
        .await
        .unwrap();
    assert_eq!(first, ipv6);
}
async fn check_pins(
    resolver: &Arc<dyn Resolver>,
    hostname: &NetLocation,
    ipv6: SocketAddr,
    ipv4: SocketAddr,
) {
    let egress = EgressSockets::Standalone;
    let v4_only = Some(DirectIpFamily::Ipv4Only);
    let pinned = ResolvedLocation::with_resolved(hostname.clone(), ipv6);
    let tcp = egress
        .resolve_tcp_candidates(resolver, &pinned, v4_only)
        .await;
    assert_eq!(tcp.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let udp = egress
        .resolve_direct_udp_target(resolver, &pinned, v4_only)
        .await;
    assert_eq!(udp.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let pinned = ResolvedLocation::with_resolved(hostname.clone(), ipv4);
    let udp = egress
        .resolve_direct_udp_target(resolver, &pinned, v4_only)
        .await;
    assert_eq!(udp.unwrap(), ipv4);
}
#[tokio::test]
async fn direct_ip_family_filters_dns_candidates_and_preserves_explicit_pins() {
    let ipv6 = "[::1]:443".parse().unwrap();
    let mapped = "[::ffff:127.0.0.2]:443".parse().unwrap();
    let ipv4 = "127.0.0.1:443".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![ipv6, mapped, ipv4]));
    let hostname = NetLocation::from_str("family.test:443", None).unwrap();
    check_family(&resolver, &hostname, ipv6, mapped, ipv4).await;
    check_pins(&resolver, &hostname, ipv6, ipv4).await;
}
fn mapped_target(listener: &tokio::net::TcpListener) -> (ResolvedLocation, SocketAddr) {
    let SocketAddr::V4(origin) = listener.local_addr().unwrap() else {
        unreachable!("the fixture owns an IPv4 listener");
    };
    let mapped = SocketAddr::new(origin.ip().to_ipv6_mapped().into(), origin.port());
    let hostname = NetLocation::from_str("family.test:443", None).unwrap();
    let target = ResolvedLocation::with_resolved(hostname, mapped);
    (target, mapped)
}
#[tokio::test]
async fn direct_ipv4_only_connects_tcp_to_an_ipv4_mapped_pin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (target, mapped) = mapped_target(&listener);
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let mut connector = SocketConnectorImpl::new_tcp(None, true);
    connector.direct_ip_family = Some(DirectIpFamily::Ipv4Only);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (mut client, (mut server, peer)) =
            tokio::try_join!(connector.connect(&resolver, &target), listener.accept()).unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(target.resolved_addr(), Some(mapped));
        client.write_all(b"mapped").await.unwrap();
        let mut received = [0; 6];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"mapped");
    })
    .await
    .expect("IPv4-only Direct TCP did not accept the mapped pin");
}

#[test]
fn direct_ipv4_only_preserves_tcp_candidate_order_with_mapped_addresses() {
    let first = "127.0.0.1:443".parse().unwrap();
    let second = "127.0.0.2:443".parse().unwrap();
    let mapped = "[::ffff:127.0.0.3]:443".parse().unwrap();
    let mut candidates = vec![first, second, mapped];
    canonicalize_mapped_tcp_candidates(&mut candidates);
    assert_eq!(
        interleave_tcp_addresses(candidates),
        [first, second, "127.0.0.3:443".parse().unwrap()],
    );
}

#[cfg(target_os = "linux")]
mod managed_linux;
#[cfg(windows)]
mod managed_windows;
#[cfg(any(target_os = "linux", windows))]
fn socket_hop_limit(socket: &socket2::SockRef<'_>, ipv6: bool) -> u32 {
    if ipv6 {
        socket.unicast_hops_v6().unwrap()
    } else {
        socket.ttl_v4().unwrap()
    }
}

#[test]
fn direct_udp_hop_limit_rejects_non_unicast_destinations() {
    let options = DirectUdpOptions {
        fragmentation: UdpFragmentation::System,
        hop_limit: NonZeroU8::new(37),
        hop_limit_datagrams: None,
        ipv4_option_padding: None,
    };
    for peer in [
        "224.0.0.1:53",
        "255.255.255.255:53",
        "[ff02::1]:53",
        "[::ffff:224.0.0.1]:53",
    ] {
        let peer = peer.parse().unwrap();
        DirectUdpOptions::default().check_peer(peer).unwrap();
        assert_eq!(
            options.check_peer(peer).unwrap_err().to_string(),
            "udp_hop_limit requires a unicast destination",
        );
    }
}

#[cfg(any(target_os = "linux", windows))]
fn mapped_peer(origin: SocketAddr, mapped: bool) -> SocketAddr {
    match (origin, mapped) {
        (SocketAddr::V4(address), true) => {
            SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
        }
        _ => origin,
    }
}
#[cfg(any(target_os = "linux", windows))]
mod udp_options;
#[cfg(any(target_os = "linux", windows))]
use udp_options::udp_socket_options;
mod deferred;
#[cfg(any(target_os = "linux", windows))]
mod tcp_options;

fn direct_selector(
    mask: &str,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> crate::client_proxy_selector::ClientProxySelector {
    use crate::address::NetLocationMask;
    use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
    let direct = ConnectRule::new(
        vec![NetLocationMask::from(mask).unwrap()],
        ConnectAction::new_allow(
            None,
            super::super::chain_builder::build_direct_chain_group(resolver.clone(), resources),
        ),
    );
    let mut fallback = ConnectRule::new(vec![NetLocationMask::ANY], ConnectAction::Block);
    fallback.policy_default = Some(blazecore_domain::routing::DomainStrategy::IpOnDemand);
    ClientProxySelector::new(vec![direct, fallback])
}

async fn judge(
    location: ResolvedLocation,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
    mask: &str,
) -> ResolvedLocation {
    use crate::client_proxy_selector::ConnectDecision;
    let selector = direct_selector(mask, resolver, resources);
    let ConnectDecision::Allow {
        remote_location, ..
    } = selector.judge(location, resolver).await.unwrap()
    else {
        panic!("expected allow")
    };
    remote_location
}
async fn check_pin(
    resolver: &Arc<dyn Resolver>,
    reachable: &tokio::net::TcpListener,
    remote_location: ResolvedLocation,
    location: ResolvedLocation,
) {
    let connector = SocketConnectorImpl::new_tcp(None, true);
    assert!(connector.connect(resolver, &remote_location).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), reachable.accept())
            .await
            .is_err()
    );
    let stream = connector.connect(resolver, &location).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), reachable.accept())
        .await
        .unwrap()
        .unwrap();
    drop(stream);
}
#[tokio::test]
async fn routed_ip_pins_first_answer_instead_of_dialing_an_unjudged_fallback() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let reachable = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let good = SocketAddr::from(([127, 0, 0, 1], reachable.local_addr().unwrap().port()));
    let resolver: Arc<dyn Resolver> =
        Arc::new(FixedResolver(vec![refused.local_addr().unwrap(), good]));
    let location: ResolvedLocation = NetLocation::from_str("fallback.example:443", None)
        .unwrap()
        .into();
    let mut pinned = location.clone();
    pinned.set_resolved(refused.local_addr().unwrap());
    let remote_location = judge(pinned, &resolver, &resources, "127.0.0.0/8").await;
    assert_eq!(
        remote_location.resolved_addr(),
        Some(refused.local_addr().unwrap())
    );
    check_pin(&resolver, &reachable, remote_location, location).await;
}
mod fallback;
mod routed;
mod verification;

#[test]
fn test_new_tcp() {
    let connector = SocketConnectorImpl::new_tcp(Some("eth0".to_string()), true);
    assert!(matches!(
        connector.transport,
        TransportConfig::Tcp(TcpSocketOptions {
            no_delay: true,
            max_segment_size: None,
            receive_window_clamp: None,
            hop_limit: None,
            user_timeout: None,
            notsent_lowat: None,
        })
    ));
    assert_eq!(connector.bind_interface, Some("eth0".to_string()));
}

#[test]
fn test_from_config_direct_protocol() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = ResolvedClientConfig::default(); // default is direct protocol
    let connector = SocketConnectorImpl::from_config(&config, None, &resources);
    assert!(connector.is_ok());
    assert!(matches!(
        connector.unwrap().transport,
        TransportConfig::Tcp(_)
    ));
}
