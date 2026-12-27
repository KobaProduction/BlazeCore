use super::*;
use crate::address::NetLocationMask;
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::dns::DnsContext;
use crate::dns::fake_ip::FakeIpOptions;
use crate::resolver::{DnsExchangeFuture, ResolveFuture};
use crate::rules::{Compiler, Expression, Network, Protocol};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RecordType};
use std::pin::Pin;
use tokio::io::ReadBuf;

mod dns;
mod metadata;
mod snell;

#[derive(Debug)]
struct FailedUdpConnector(io::ErrorKind);

#[async_trait::async_trait]
impl crate::tcp::socket_connector::SocketConnector for FailedUdpConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        unreachable!()
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::Error::new(self.0, "test UDP dial failure"))
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

pub(crate) fn protocol_failure_selector(blocked: bool) -> Arc<ClientProxySelector> {
    udp_failure_selector(
        Expression::Protocol(vec![if blocked {
            Protocol::Dtls
        } else {
            Protocol::Stun
        }]),
        io::ErrorKind::PermissionDenied,
    )
}

pub(crate) fn udp_failure_selector(
    condition: Expression,
    dial_error: io::ErrorKind,
) -> Arc<ClientProxySelector> {
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    let predicate = Compiler::default().compile(condition).unwrap();
    Arc::new(ClientProxySelector::new(vec![ConnectRule::compiled(
        predicate,
        false,
        ConnectAction::new_allow(
            None,
            ClientChainGroup::new(vec![ClientProxyChain::new(
                vec![InitialHopEntry::Direct(Arc::new(FailedUdpConnector(
                    dial_error,
                )))],
                vec![],
            )]),
        ),
    )]))
}

#[derive(Clone, Copy)]
pub(crate) enum PacketMode {
    Fixed,
    Uot,
    Socks,
}

impl PacketMode {
    fn address(self, target: &NetLocation) -> Vec<u8> {
        match self {
            Self::Fixed => Vec::new(),
            Self::Socks => crate::socks_handler::write_location_to_vec(target).unwrap(),
            Self::Uot => {
                let mut bytes = vec![0; 260];
                let len = crate::uot::uot_common::write_uot_address(&mut bytes, target).unwrap();
                bytes.truncate(len);
                bytes
            }
        }
    }

    pub(crate) fn packet(self, target: &NetLocation, payload: &[u8]) -> Vec<u8> {
        let mut bytes = self.address(target);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    pub(crate) fn reply<'a>(self, target: &NetLocation, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let address = self.address(target);
        if bytes.len() < address.len() + 2 {
            return None;
        }
        assert_eq!(
            &bytes[..address.len()],
            address,
            "wire reply identity changed"
        );
        let offset = address.len();
        let len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        if bytes.len() < offset + 2 + len {
            return None;
        }
        assert_eq!(bytes.len(), offset + 2 + len, "unexpected extra datagram");
        Some(&bytes[offset + 2..])
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpCase {
    Dns,
    Tls,
    Http,
    Stun,
    Dtls,
    StunHostname,
}

impl UdpCase {
    pub(crate) const ALL: [Self; 6] = [
        Self::Dns,
        Self::Tls,
        Self::Http,
        Self::Stun,
        Self::Dtls,
        Self::StunHostname,
    ];
    pub(crate) fn classified(self) -> bool {
        matches!(self, Self::Stun | Self::Dtls | Self::StunHostname)
    }
    fn payload(self) -> Vec<u8> {
        match self {
            UdpCase::Dns => query(RecordType::A),
            UdpCase::Tls => crate::sniff::tests::hello(&rustls::version::TLS13, true),
            UdpCase::Http => crate::sniff::tests::http_request(),
            UdpCase::Stun | UdpCase::StunHostname => crate::sniff::udp::tests::stun_packet(),
            UdpCase::Dtls => crate::sniff::udp::tests::dtls_packet(),
        }
    }
    fn target(self, context: &DnsContext) -> NetLocation {
        match self {
            Self::Dns => NetLocation::from_str("unresolvable.invalid:53", None).unwrap(),
            Self::StunHostname => NetLocation::from_str("restored.example:443", None).unwrap(),
            _ => {
                NetLocation::from_ip_addr(context.allocate("restored.example", false).unwrap(), 443)
            }
        }
    }
    fn conditions(self) -> Expression {
        let mut conditions = vec![
            Expression::Domain(vec!["restored.example".into()]),
            Expression::Network(vec![Network::Udp]),
        ];
        if self.classified() {
            let protocol = if self == UdpCase::Dtls {
                Protocol::Dtls
            } else {
                Protocol::Stun
            };
            conditions.push(Expression::Protocol(vec![protocol]));
        }
        Expression::All(conditions)
    }
}

async fn echo(tasks: &mut tokio::task::JoinSet<()>, expected: Vec<u8>) -> NetLocation {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let destination = NetLocation::from_str(
        &format!("127.0.0.1:{}", socket.local_addr().unwrap().port()),
        None,
    )
    .unwrap();
    tasks.spawn(async move {
        let mut bytes = [0; 4096];
        let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..len], expected);
        socket.send_to(&bytes[..len], peer).await.unwrap();
    });
    destination
}

fn echo_rule(
    case: UdpCase,
    destination: NetLocation,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ConnectRule {
    let predicate = Compiler::default().compile(case.conditions()).unwrap();
    ConnectRule::compiled(
        predicate,
        false,
        ConnectAction::new_allow(
            Some(destination),
            crate::tcp::chain_builder::build_direct_chain_group(resolver, resources),
        ),
    )
}

pub(crate) struct UdpFixture {
    pub selector: Arc<ClientProxySelector>,
    pub resolver: Arc<dyn Resolver>,
    pub target: NetLocation,
    dns: bool,
    payload: Vec<u8>,
}

fn block_sniffed_name() -> ConnectRule {
    ConnectRule::new(
        vec![NetLocationMask::from("sniff.example").unwrap()],
        ConnectAction::Block,
    )
}
impl UdpFixture {
    pub(crate) async fn new(
        case: UdpCase,
        tasks: &mut tokio::task::JoinSet<()>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let dns = case == UdpCase::Dns;
        let resolver: Arc<dyn Resolver> = Arc::new(RealDns);
        let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
        let payload = case.payload();
        let target = case.target(&context);
        let mut rules = vec![block_sniffed_name()];
        if !dns {
            let destination = echo(tasks, payload.clone()).await;
            rules.push(echo_rule(case, destination, resolver.clone(), resources));
        }
        let selector = Self::selector(rules, case, context);
        Self {
            selector,
            resolver,
            target,
            dns,
            payload,
        }
    }

    fn selector(
        rules: Vec<ConnectRule>,
        case: UdpCase,
        context: Arc<DnsContext>,
    ) -> Arc<ClientProxySelector> {
        Arc::new(
            ClientProxySelector::new(rules)
                .with_sniff(!case.classified())
                .with_fake_dns_context(Some(context))
                .unwrap(),
        )
    }

    pub(crate) fn request(&self, mode: PacketMode) -> Vec<u8> {
        let mut bytes = Vec::new();
        if self.dns {
            bytes.extend(mode.packet(&self.target, b"not DNS"));
        }
        bytes.extend(mode.packet(&self.target, &self.payload));
        bytes
    }

    pub(crate) fn uot_header(&self, fixed: bool) -> Vec<u8> {
        let mut bytes = vec![u8::from(fixed)];
        bytes.extend(crate::socks_handler::write_location_to_vec(&self.target).unwrap());
        bytes
    }

    pub(crate) fn assert_reply(&self, payload: &[u8]) {
        if self.dns {
            let reply = Message::from_vec(payload).unwrap();
            assert_eq!(reply.metadata.id, 42);
            assert_eq!(
                reply.queries,
                Message::from_vec(&self.payload).unwrap().queries
            );
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert!(matches!(
                reply.answers[0].data,
                hickory_resolver::proto::rr::RData::A(_)
            ));
        } else {
            assert_eq!(payload, self.payload);
        }
    }

    pub(crate) async fn read_reply(
        &self,
        peer: &mut (impl tokio::io::AsyncRead + Unpin),
        mode: PacketMode,
    ) {
        use tokio::io::AsyncReadExt;
        let mut bytes = Vec::new();
        loop {
            bytes.push(peer.read_u8().await.unwrap());
            if let Some(payload) = mode.reply(&self.target, &bytes) {
                self.assert_reply(payload);
                break;
            }
        }
    }
}

#[tokio::test]
async fn policy_block_is_distinct_from_transport_permission_denial() {
    let resolver: Arc<dyn Resolver> = Arc::new(RealDns);
    let selector = ClientProxySelector::new(Vec::new());
    let blocked = route_udp(
        &selector,
        NetLocation::from_str("192.0.2.1:443", None).unwrap(),
        &resolver,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(blocked.kind(), io::ErrorKind::PermissionDenied);
    assert!(is_policy_block(&blocked));
    assert!(!is_policy_block(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "outbound handshake rejected"
    )));
}

#[derive(Debug)]
struct RealDns;

impl Resolver for RealDns {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        Box::pin(async { Err(io::ErrorKind::NotFound.into()) })
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        Box::pin(async move {
            let mut response = Message::from_vec(&request).unwrap().into_response();
            response.metadata.response_code = ResponseCode::NXDomain;
            Ok(response.to_vec().unwrap())
        })
    }
}

fn query(kind: RecordType) -> Vec<u8> {
    let mut request = Message::query();
    request.metadata.id = 42;
    request.add_query(Query::query(
        Name::from_ascii("test.example.").unwrap(),
        kind,
    ));
    request.to_vec().unwrap()
}

async fn setup_fixed_fixture<S: AsyncMessageStream>(
    inbound: &mut PeekMessageStream<S>,
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    destination: NetLocation,
    early_action: super::fixed::EarlyAction,
) -> super::fixed::FixedSetup {
    use super::fixed::{DeadlineProfile, FixedRequest, SetupTimeout, setup_fixed};
    setup_fixed(
        inbound,
        selector,
        resolver,
        SetupTimeout::STANDARD,
        FixedRequest {
            destination,
            source: None,
            early_action,
            deadlines: DeadlineProfile::RouteAndAcquire,
        },
    )
    .await
    .unwrap()
}
