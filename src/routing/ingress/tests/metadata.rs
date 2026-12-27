use super::*;
use crate::control::catalog::RuleDescription;
use crate::control::flows::{FlowContext, FlowRegistry};
use tokio::io::AsyncWriteExt;
struct Fixture {
    resources: Arc<crate::resources::ResourceScope>,
    resolver: Arc<dyn Resolver>,
    destination: NetLocation,
    original: NetLocation,
}

#[tokio::test]
async fn classified_udp_reaches_flow_metadata_and_notes() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(RealDns);
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let destination = NetLocation::from_ip_addr(
        "127.0.0.1".parse().unwrap(),
        socket.local_addr().unwrap().port(),
    );
    let original = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    let fixture = Fixture {
        resources,
        resolver,
        destination,
        original,
    };
    for fixed in [false, true] {
        for sample in samples() {
            fixture.verify(fixed, sample).await;
        }
    }
}
type Sample = (bool, Vec<u8>, &'static str, Vec<&'static str>);
fn samples() -> [Sample; 4] {
    [
        (
            true,
            crate::sniff::udp::tests::stun_packet(),
            "stun",
            vec!["UDP protocol stun"],
        ),
        (
            true,
            crate::sniff::udp::tests::dtls_packet(),
            "dtls",
            vec!["UDP protocol dtls"],
        ),
        (true, b"unknown".to_vec(), "", vec!["UDP protocol unknown"]),
        (false, crate::sniff::udp::tests::stun_packet(), "", vec![]),
    ]
}
fn description(registry: Arc<FlowRegistry>) -> Arc<RuleDescription> {
    Arc::new(RuleDescription {
        payload: "traffic".into(),
        proxy: "DIRECT".into(),
        context: Some(Arc::new(FlowContext {
            registry,
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        })),
    })
}

impl Fixture {
    async fn verify(&self, fixed: bool, (enabled, packet, label, expected_notes): Sample) {
        let registry = Arc::new(FlowRegistry::new(true));
        let selector = self.selector(enabled, registry.clone());
        let stream = self.open(fixed, &selector, &packet).await;
        let flow = stream.flow().unwrap();
        self.check_metadata(flow, label);
        check_notes(flow, expected_notes);
        assert_eq!(registry.snapshot(0).connections.len(), 1);
        drop(stream);
        assert!(registry.snapshot(0).connections.is_empty());
    }
    fn selector(&self, enabled: bool, registry: Arc<FlowRegistry>) -> ClientProxySelector {
        let group = crate::tcp::chain_builder::build_direct_chain_group(
            self.resolver.clone(),
            &self.resources,
        )
        .with_description(Some(description(registry)));
        let condition = if enabled {
            Expression::Any(vec![
                Expression::Protocol(vec![Protocol::Stun, Protocol::Dtls]),
                Expression::Network(vec![Network::Udp]),
            ])
        } else {
            Expression::Network(vec![Network::Udp])
        };
        ClientProxySelector::new(vec![ConnectRule::compiled(
            Compiler::default().compile(condition).unwrap(),
            false,
            ConnectAction::new_allow(Some(self.destination.clone()), group),
        )])
    }
    async fn open(
        &self,
        fixed: bool,
        selector: &ClientProxySelector,
        packet: &[u8],
    ) -> Box<dyn AsyncMessageStream> {
        if !fixed {
            return connect_udp_packet(
                selector,
                self.original.clone(),
                &self.resolver,
                None,
                packet,
            )
            .await
            .unwrap();
        }
        self.open_fixed(selector, packet).await
    }
    async fn open_fixed(
        &self,
        selector: &ClientProxySelector,
        packet: &[u8],
    ) -> Box<dyn AsyncMessageStream> {
        let (mut peer, inbound) = tokio::io::duplex(1024);
        peer.write_all(&PacketMode::Fixed.packet(&self.original, packet))
            .await
            .unwrap();
        let mut inbound = PeekMessageStream::new(crate::vless::VlessMessageStream::new(inbound));
        setup_fixed_fixture(
            &mut inbound,
            selector,
            &self.resolver,
            self.original.clone(),
            fixed::EarlyAction::None,
        )
        .await
        .outbound
        .stream
    }
    fn check_metadata(&self, flow: &crate::control::flows::FlowEntry, label: &str) {
        assert_eq!(flow.metadata.network, "udp");
        assert_eq!(flow.metadata.protocol, "Socks5");
        assert_eq!(flow.metadata.sniff_protocol, label);
        assert_eq!(
            flow.metadata.blazecore_original_destination,
            self.original.to_string()
        );
        assert_eq!(
            flow.metadata.remote_destination,
            self.destination.to_string()
        );
    }
}
fn check_notes(flow: &crate::control::flows::FlowEntry, expected_notes: Vec<&str>) {
    let snapshot = serde_json::to_value(flow.notes.as_ref().unwrap().snapshot()).unwrap();
    let protocol_notes: Vec<_> = snapshot
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|note| note["text"].as_str())
        .filter(|text| text.starts_with("UDP protocol "))
        .collect();
    assert_eq!(protocol_notes, expected_notes);
}
