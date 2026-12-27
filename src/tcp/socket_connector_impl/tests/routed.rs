use super::*;
use tokio::net::TcpListener;

struct Direct {
    reachable: TcpListener,
    refused: SocketAddr,
    location: ResolvedLocation,
    resolver: Arc<dyn Resolver>,
}

impl Direct {
    async fn start() -> Self {
        let reachable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = reachable.local_addr().unwrap();
        let refused = SocketAddr::from(([127, 0, 0, 2], good.port()));
        let location = NetLocation::from_str("fallback.example", Some(good.port()))
            .unwrap()
            .into();
        let resolver = Arc::new(FixedResolver(vec![refused, good]));
        Self {
            reachable,
            refused,
            location,
            resolver,
        }
    }

    async fn route(&self, mask: &str) -> ResolvedLocation {
        let resources = crate::resources::test_support::new_scope(Default::default());
        judge(self.location.clone(), &self.resolver, &resources, mask).await
    }
}

#[tokio::test]
async fn direct_udp_forced_family_precedes_the_reply_pin() {
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    let mut connector = SocketConnectorImpl::new_tcp(None, true);
    connector.target_strategy = crate::config::client::TargetStrategy::ForceIPv6;
    let direct = InitialHopEntry::Direct(Arc::new(connector));
    let chain = ClientProxyChain::new(vec![direct], vec![]);
    let group = ClientChainGroup::new(vec![chain]);
    let v6 = "[2001:db8::7]:443".parse().unwrap();
    let mut name = ResolvedLocation::from(NetLocation::from_str("direct.test:443", None).unwrap());
    name.set_route_candidates(vec!["192.0.2.7:443".parse().unwrap(), v6]);
    let no_dns: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let target = group.direct_udp_target(&no_dns, name).await.unwrap();
    let peer = EgressSockets::Standalone
        .resolve_direct_udp_target(&no_dns, &target, None)
        .await
        .unwrap();
    assert_eq!(peer, v6);
}

#[derive(Debug)]
struct DualStack;

impl Resolver for DualStack {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("Direct with a fixed family must not choose randomly from A and AAAA")
    }

    fn resolve_family(&self, location: &NetLocation, ipv6: bool) -> crate::resolver::ResolveFuture {
        assert!(!ipv6);
        let address = SocketAddr::from(([127, 0, 0, 1], location.port()));
        Box::pin(async move { Ok(vec![address]) })
    }
}

fn ipv4_group(
    strategy: crate::config::client::TargetStrategy,
) -> crate::client_proxy_chain::ClientChainGroup {
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    let mut connector = SocketConnectorImpl::new_tcp(None, true);
    connector.target_strategy = strategy;
    connector.direct_ip_family = Some(DirectIpFamily::Ipv4Only);
    let direct = InitialHopEntry::Direct(Arc::new(connector));
    ClientChainGroup::new(vec![ClientProxyChain::new(vec![direct], vec![])])
}

#[tokio::test]
async fn direct_applies_ip_family_before_selecting_tcp_and_udp_targets() {
    use crate::config::client::TargetStrategy::{ForceIP, ForceIPv6v4, UseIP};
    let reachable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = reachable.local_addr().unwrap();
    let name = NetLocation::from_str("direct.test", Some(peer.port())).unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(DualStack);
    for strategy in [UseIP, ForceIP, ForceIPv6v4] {
        let group = ipv4_group(strategy);
        let target = group
            .direct_udp_target(&resolver, (&name).into())
            .await
            .unwrap();
        assert_eq!(target.location().to_socket_addr_nonblocking(), Some(peer));
        let client = group.connect_tcp((&name).into(), &resolver).await.unwrap();
        let _accepted = reachable.accept().await.unwrap();
        drop(client);
    }
}

fn two_ipv6_paths() -> crate::client_proxy_selector::ClientProxySelector {
    use crate::address::NetLocationMask;
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
    let path = || {
        let mut connector = SocketConnectorImpl::new_tcp(None, true);
        connector.target_strategy = crate::config::client::TargetStrategy::ForceIPv6;
        let direct = InitialHopEntry::Direct(Arc::new(connector));
        ClientProxyChain::new(vec![direct], vec![])
    };
    let group = ClientChainGroup::new(vec![path(), path()]);
    ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(None, group),
    )])
}

#[tokio::test]
async fn multiple_direct_paths_select_ipv6_before_sending_udp() {
    use crate::routing::ingress::DatagramCapability;
    let receiver = UdpSocket::bind("[::1]:0").await.unwrap();
    let v6 = receiver.local_addr().unwrap();
    let v4 = SocketAddr::from(([127, 0, 0, 1], v6.port()));
    let name = NetLocation::from_str("direct.test", Some(v6.port())).unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![v4, v6]));
    let selector = two_ipv6_paths();
    let ingress = DatagramCapability::new(&selector, &resolver);
    for ip_only in [false, true, true] {
        let target = ingress.prepare(name.clone(), b"ping").unwrap();
        let mut setup = ingress.connect(target, ip_only, None).await.unwrap();
        if ip_only {
            assert_eq!(setup.reply_identity.to_socket_addr_nonblocking(), Some(v6));
        } else {
            assert_eq!(setup.reply_identity, name);
        }
        check_ipv6(&mut *setup.stream, &receiver).await;
    }
}

async fn check_ipv6(
    stream: &mut dyn crate::async_stream::AsyncMessageStream,
    receiver: &UdpSocket,
) {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, b"ping"))
        .await
        .unwrap();
    let mut buffer = [0; 8];
    let len = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], b"ping");
}

#[tokio::test]
async fn direct_forced_family_keeps_all_answers_until_tcp_connect() {
    use crate::config::client::TargetStrategy::{ForceIPv4, ForceIPv4v6};
    let flow = Direct::start().await;
    for strategy in [ForceIPv4, ForceIPv4v6] {
        let group = ipv4_group(strategy);
        let client = group.connect_tcp(flow.location.clone(), &flow.resolver);
        let (setup, _) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::try_join!(client, flow.reachable.accept())
        })
        .await
        .unwrap()
        .unwrap();
        drop(setup);
    }
}

#[tokio::test]
async fn direct_never_retries_an_address_outside_the_selected_rule() {
    let flow = Direct::start().await;
    let target = flow.route("127.0.0.2/32").await;
    assert_eq!(target.route_candidates().unwrap(), [flow.refused]);
    let changed: Arc<dyn Resolver> =
        Arc::new(FixedResolver(vec![flow.reachable.local_addr().unwrap()]));
    let udp = EgressSockets::Standalone
        .resolve_direct_udp_target(&changed, &target, None)
        .await
        .unwrap();
    assert_eq!(udp, flow.refused);
    check_pin(&changed, &flow.reachable, target, flow.location).await;
}

#[tokio::test]
async fn direct_retries_a_second_approved_address_without_another_lookup() {
    let flow = Direct::start().await;
    let target = flow.route("127.0.0.0/8").await;
    let expected = [flow.refused, flow.reachable.local_addr().unwrap()];
    assert_eq!(target.route_candidates().unwrap(), expected);
    let no_dns: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
    let connector = SocketConnectorImpl::new_tcp(None, true);
    let client = connector.connect(&no_dns, &target).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), flow.reachable.accept())
        .await
        .unwrap()
        .unwrap();
    drop(client);
}
