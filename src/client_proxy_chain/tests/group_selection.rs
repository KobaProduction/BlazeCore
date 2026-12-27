use super::*;
use crate::control::flows::FlowRegistry;
use blazecore_domain::anti_dpi::DatagramStrategy;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Calls = Arc<Mutex<Vec<(&'static str, &'static str)>>>;
#[derive(Debug)]
struct InterfaceSocket {
    name: &'static str,
    calls: Calls,
}
#[async_trait]
impl SocketConnector for InterfaceSocket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.calls.lock().unwrap().push(("tcp", self.name));
        let (stream, mut peer) = tokio::io::duplex(16);
        peer.write_all(self.name.as_bytes()).await?;
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.calls.lock().unwrap().push(("udp", self.name));
        Ok(Box::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?))
    }
    fn bind_interface(&self) -> Option<&str> {
        Some(self.name)
    }
}
fn direct_group(names: &[&'static str]) -> (ClientChainGroup, Calls) {
    let calls = Calls::default();
    let chains = names
        .iter()
        .map(|&name| {
            ClientProxyChain::new(
                vec![InitialHopEntry::Direct(Arc::new(InterfaceSocket {
                    name,
                    calls: calls.clone(),
                }))],
                vec![],
            )
        })
        .collect();
    (ClientChainGroup::new(chains), calls)
}
fn observed(group: ClientChainGroup) -> (ClientChainGroup, Arc<FlowRegistry>) {
    let registry = Arc::new(FlowRegistry::default());
    let group = group.with_description(Some(Arc::new(RuleDescription {
        payload: "all".into(),
        proxy: "test".into(),
        context: Some(Arc::new(FlowContext {
            registry: registry.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "test".into(),
        })),
    })));
    (group, registry)
}
fn resolver_and_target() -> (Arc<dyn Resolver>, ResolvedLocation) {
    (
        Arc::new(crate::resolver::NativeResolver::new()),
        NetLocation::from_str("192.0.2.1:80", None).unwrap().into(),
    )
}
#[tokio::test]
async fn actual_udp_and_dns_share_cursor_while_tcp_streams_remain_pinned() {
    for tracked in [false, true] {
        exercise_interleaved_group(tracked).await;
    }
}
async fn assert_pinned_tcp_payloads(
    first: &mut TcpClientSetupResult,
    second: &mut TcpClientSetupResult,
) {
    let mut bytes = [0; 4];
    first.client_stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"east");
    second.client_stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"west");
}
async fn exercise_interleaved_group(tracked: bool) {
    let (group, calls) = direct_group(&["east", "west"]);
    let group = if tracked { observed(group).0 } else { group };
    let (resolver, target) = resolver_and_target();
    assert_east(&group);
    let udp = group
        .connect_udp_with_info(&resolver, target.clone(), FlowInfo::default())
        .await
        .unwrap();
    let mut first = group.connect_tcp(target.clone(), &resolver).await.unwrap();
    assert_east(&group);
    let mut second = group.connect_tcp(target, &resolver).await.unwrap();
    assert_pinned_tcp_payloads(&mut first, &mut second).await;
    assert_interleaved_calls(&calls);
    assert_eq!(first.client_stream.flow().is_some(), tracked);
    assert_eq!(udp.flow().is_some(), tracked);
    assert_eq!(group.next_tcp_index.load(Ordering::Relaxed), 2);
    assert_eq!(group.next_udp_index.load(Ordering::Relaxed), 3);
}
#[tokio::test]
async fn actual_group_cursor_wraps_as_u32_before_mapping() {
    let (group, calls) = direct_group(&["a", "b", "c"]);
    let (resolver, target) = resolver_and_target();
    group.next_udp_index.store(u32::MAX, Ordering::Relaxed);
    group.next_tcp_index.store(u32::MAX, Ordering::Relaxed);
    assert_eq!(
        group.select_bind_interface().unwrap().as_deref(),
        Some(["a", "b", "c"][u32::MAX as usize % 3])
    );
    group
        .connect_udp_with_info(&resolver, target.clone(), FlowInfo::default())
        .await
        .unwrap();
    group.connect_tcp(target.clone(), &resolver).await.unwrap();
    group.connect_tcp(target, &resolver).await.unwrap();
    assert_wrapped(&calls);
    assert_eq!(group.next_udp_index.load(Ordering::Relaxed), 1);
    assert_eq!(group.next_tcp_index.load(Ordering::Relaxed), 1);
}
#[tokio::test]
async fn actual_rejections_preserve_both_cursors_and_publish_no_flow() {
    let (group, registry) = tcp_only();
    let (resolver, target) = resolver_and_target();
    group.next_tcp_index.store(9, Ordering::Relaxed);
    group.next_udp_index.store(7, Ordering::Relaxed);
    let error = group
        .connect_udp_with_info(&resolver, target, FlowInfo::default())
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "No chains in group support UDP");
    assert_eq!(
        group.select_bind_interface().unwrap_err().to_string(),
        "UDP DNS requires a direct chain"
    );
    assert_eq!(group.next_tcp_index.load(Ordering::Relaxed), 9);
    assert_eq!(group.next_udp_index.load(Ordering::Relaxed), 7);
    assert!(registry.snapshot(0).connections.is_empty());
}

#[tokio::test]
async fn scalar_anti_dpi_rejects_wrong_transport_before_dial() {
    let (resolver, target) = resolver_and_target();
    for strategy in [
        DatagramStrategy::QuicInitialRepeat(Default::default()),
        DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
    ] {
        reject_tcp(strategy, &resolver, &target).await;
    }
    reject_udp(&resolver, target).await;
}
async fn reject_tcp(
    strategy: DatagramStrategy,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) {
    let (group, calls) = direct_group(&["direct"]);
    let udp = group.with_anti_dpi(Some(ProfileStrategies::single(Strategy::Datagram(
        strategy,
    ))));
    let error = udp
        .connect_tcp(target.clone(), resolver)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(
        error.to_string(),
        "the selected anti_dpi profile requires UDP"
    );
    assert!(calls.lock().unwrap().is_empty());
    assert_eq!(udp.next_tcp_index.load(Ordering::Relaxed), 0);
}
fn http_strategy() -> Strategy {
    Strategy::HttpHostCase(
        blazecore_domain::anti_dpi::HttpHostCase::with_host_options(
            Some("hOsT"),
            Default::default(),
        )
        .unwrap(),
    )
}
async fn reject_udp(resolver: &Arc<dyn Resolver>, target: ResolvedLocation) {
    let (group, calls) = direct_group(&["direct"]);
    let strategy = http_strategy();
    let tcp = group.with_anti_dpi(Some(ProfileStrategies::single(strategy)));
    let error = tcp
        .connect_udp_with_info(resolver, target, FlowInfo::default())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(
        error.to_string(),
        "the selected anti_dpi profile requires TCP"
    );
    assert!(calls.lock().unwrap().is_empty());
    assert_eq!(tcp.next_udp_index.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn observed_failed_dial_consumes_only_tcp_ticket_without_registering_flow() {
    let group = ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![proxy_entry(1080, true)],
        vec![],
    )]);
    let (group, registry) = observed(group);
    let (resolver, target) = resolver_and_target();
    let error = group
        .connect_tcp_with_info(target, &resolver, FlowInfo::default(), None)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert_eq!(group.next_tcp_index.load(Ordering::Relaxed), 1);
    assert_eq!(group.next_udp_index.load(Ordering::Relaxed), 0);
    assert!(registry.snapshot(0).connections.is_empty());
}

fn assert_east(group: &ClientChainGroup) {
    assert_eq!(
        group.select_bind_interface().unwrap().as_deref(),
        Some("east")
    );
}
fn assert_wrapped(calls: &Calls) {
    assert_eq!(
        *calls.lock().unwrap(),
        [
            ("udp", "a"),
            ("tcp", ["a", "b", "c"][u32::MAX as usize % 3]),
            ("tcp", "a")
        ]
    );
}
fn tcp_only() -> (ClientChainGroup, Arc<FlowRegistry>) {
    let group = ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![proxy_entry(1080, false)],
        vec![],
    )]);
    observed(group)
}

fn assert_interleaved_calls(calls: &Calls) {
    assert_eq!(
        *calls.lock().unwrap(),
        [("udp", "west"), ("tcp", "east"), ("tcp", "west")]
    );
}
