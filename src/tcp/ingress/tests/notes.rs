use super::*;
use crate::control::catalog::RuleDescription;
use crate::control::connection_notes::MAX_FLOWS;
use crate::control::flows::{FlowContext, FlowRegistry};
use futures::FutureExt;
#[derive(Debug)]
struct Fixture(&'static str);
impl Resolver for Fixture {
    fn route_resolver(&self, route: crate::dns::DnsRoute) -> Option<Arc<dyn Resolver>> {
        // A protected routing resolver surfaces lookup failures to the ingress.
        (route == crate::dns::DnsRoute::Unknown)
            .then(|| Arc::new(Self(self.0)) as Arc<dyn Resolver>)
    }

    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let mode = self.0;
        Box::pin(async move {
            if mode == "dns_failed" {
                Err(io::Error::new(io::ErrorKind::NotFound, "secret DNS error"))
            } else {
                Ok(vec!["192.0.2.1:443".parse().unwrap()])
            }
        })
    }
}
#[async_trait::async_trait]
impl SocketConnector for Fixture {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if self.0 == "aborted" {
            std::future::pending().await
        } else if self.0 == "dial_failed" {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "secret dial error",
            ))
        } else {
            Ok(Box::new(tokio::io::duplex(128).0))
        }
    }
    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Ok(Box::new(crate::vless::VlessMessageStream::new(
            self.connect(resolver, &target).await?,
        )))
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}
fn described_group(mode: &'static str, registry: &Arc<FlowRegistry>) -> ClientChainGroup {
    ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(Fixture(mode)))],
        vec![],
    )])
    .with_description(Some(Arc::new(RuleDescription {
        payload: "all".into(),
        proxy: "DIRECT".into(),
        context: Some(Arc::new(FlowContext {
            registry: registry.clone(),
            generation: 11,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "fixture".into(),
        })),
    })))
}
type NotesFixture = (ClientProxySelector, Arc<dyn Resolver>, Arc<FlowRegistry>);

pub(super) fn notes_fixture(mode: &'static str) -> NotesFixture {
    let registry = Arc::new(FlowRegistry::new(true));
    let group = described_group(mode, &registry);
    let mut rules = Vec::new();
    if mode == "blocked" {
        rules.push(ConnectRule::new(
            vec![NetLocationMask::ANY],
            ConnectAction::Block,
        ));
    }
    rules.push(ConnectRule::new(
        vec![NetLocationMask::from("192.0.2.1").unwrap()],
        ConnectAction::new_allow(None, group),
    ));
    rules.push(default_block());
    (
        ClientProxySelector::new(rules),
        Arc::new(Fixture(mode)),
        registry,
    )
}

fn default_block() -> ConnectRule {
    let mut fallback = ConnectRule::new(vec![NetLocationMask::ANY], ConnectAction::Block);
    fallback.policy_default = Some(blazecore_domain::routing::DomainStrategy::IpOnDemand);
    fallback
}

fn check_active(registry: &FlowRegistry) {
    let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
    let connection = &snapshot["connections"][0];
    assert_eq!(connection["blazecoreGeneration"], 11);
    let notes = connection["notes"].as_array().unwrap();
    let text = serde_json::to_string(notes).unwrap();
    assert!(text.contains("DNS answer"));
    assert!(text.contains("selected rule: all"));
    assert!(text.contains("outbound ready"));
    assert!(!text.contains("secret"));
}
fn slots(registry: &FlowRegistry) -> Vec<Arc<ConnectionNotes>> {
    (0..MAX_FLOWS)
        .map(|_| registry.start_notes().unwrap())
        .collect()
}
pub(super) async fn connect(
    udp: bool,
    mode: &str,
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    registry: &FlowRegistry,
) -> io::Result<()> {
    let target = NetLocation::from_str("fixture.test:443", None).unwrap();
    if udp {
        let stream = crate::routing::ingress::connect_udp(selector, target, resolver, None).await?;
        check_active(registry);
        drop(stream);
    } else {
        let setup = PreparedTcp::new(selector, target, vec![])?
            .connect(&mut tokio::io::empty(), selector, resolver)
            .await?;
        if setup.setup.is_some() {
            check_active(registry);
        } else {
            assert_eq!(mode, "blocked");
        }
        drop(setup);
    }
    Ok::<_, io::Error>(())
}
async fn check_mode(udp: bool, mode: &'static str) {
    let (selector, resolver, registry) = notes_fixture(mode);
    let operation = connect(udp, mode, &selector, &resolver, &registry);
    let mut operation = Box::pin(operation);
    if mode == "aborted" {
        assert!(operation.as_mut().now_or_never().is_none());
        drop(operation);
    } else {
        let result = operation.await;
        assert_eq!(
            result.is_err(),
            matches!(mode, "dns_failed" | "dial_failed") || udp && mode == "blocked"
        );
    }
    assert!(registry.snapshot(0).connections.is_empty());
    let slots = slots(&registry);
    assert!(registry.start_notes().is_none());
    drop(slots);
}
#[tokio::test]
async fn connection_notes_tcp_udp_setup_and_failures_have_no_history() {
    for udp in [false, true] {
        for mode in ["success", "blocked", "dns_failed", "dial_failed", "aborted"] {
            check_mode(udp, mode).await;
        }
    }
}

#[tokio::test]
async fn connection_notes_local_dns_releases_admission_before_routing() {
    let (selector, resolver, registry) = notes_fixture("success");
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let selector = selector.with_fake_dns_context(Some(context)).unwrap();
    let prepared = PreparedTcp::new(
        &selector,
        NetLocation::from_str("192.0.2.1:53", None).unwrap(),
        vec![],
    )
    .unwrap();
    assert!(prepared.notes.is_none());
    let slots = slots(&registry);
    let route = prepared
        .route(&mut tokio::io::empty(), &selector, &resolver)
        .await
        .unwrap();
    assert!(route.info.notes.is_none());
    assert!(matches!(route.target, TcpRouteTarget::LocalDns(_)));
    drop(slots);
}

async fn after_admission(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    target: NetLocation,
    udp: bool,
    slots: &mut Vec<Arc<ConnectionNotes>>,
) {
    if udp {
        let route = crate::routing::ingress::route_udp(selector, target, resolver)
            .await
            .unwrap();
        drop(slots.pop());
        let stream = route.connect(resolver).await.unwrap().stream;
        assert!(stream.flow().unwrap().notes.is_none());
    } else {
        let prepared = PreparedTcp::new(selector, target, vec![]).unwrap();
        drop(slots.pop());
        let setup = prepared
            .connect(&mut tokio::io::empty(), selector, resolver)
            .await
            .unwrap()
            .setup
            .unwrap();
        assert!(setup.client_stream.flow().unwrap().notes.is_none());
    }
}
#[tokio::test]
async fn connection_notes_saturated_ingress_does_not_retry_at_dial() {
    for udp in [false, true] {
        let (selector, resolver, registry) = notes_fixture("success");
        let mut slots = slots(&registry);
        let target = NetLocation::from_str("fixture.test:443", None).unwrap();
        after_admission(&selector, &resolver, target, udp, &mut slots).await;
        assert!(registry.start_notes().is_some());
    }
}
