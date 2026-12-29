mod application_contract;
mod diagnostics;
use super::*;
use crate::address::{NetLocationMask, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::tcp::socket_connector::SocketConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

pub(crate) const TARGET: &str = "203.0.113.1:443";

mod http;
mod inspection;
mod notes;
use notes::notes_fixture;
#[derive(Debug)]
struct FailedConnector(io::ErrorKind);

#[async_trait::async_trait]
impl SocketConnector for FailedConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        Err(io::Error::new(self.0, "test dial failure"))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

fn failed_action(kind: io::ErrorKind) -> ConnectAction {
    ConnectAction::new_allow(
        None,
        ClientChainGroup::new(vec![ClientProxyChain::new(
            vec![InitialHopEntry::Direct(Arc::new(FailedConnector(kind)))],
            vec![],
        )]),
    )
}
pub(crate) fn failure_selector(
    sniff: bool,
    kind: Option<io::ErrorKind>,
) -> Arc<ClientProxySelector> {
    let action = kind.map_or(ConnectAction::Block, failed_action);
    Arc::new(
        ClientProxySelector::new(vec![ConnectRule::new(
            vec![
                NetLocationMask::from("sniff.example").unwrap(),
                NetLocationMask::ANY,
            ],
            action,
        )])
        .with_sniff(sniff),
    )
}

pub(crate) async fn socks_target(
    expected: Vec<u8>,
    tasks: &mut JoinSet<()>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> (Arc<ClientProxySelector>, Arc<dyn Resolver>) {
    socks_target_at(expected, TARGET, "sniff.example", tasks, resources).await
}

async fn socks_target_at(
    expected: Vec<u8>,
    target: &str,
    mask: &str,
    tasks: &mut JoinSet<()>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> (Arc<ClientProxySelector>, Arc<dyn Resolver>) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let selector = socks_selector(listener.local_addr().unwrap().port(), mask, resources);
    let target = NetLocation::from_str(target, None).unwrap();
    tasks.spawn(serve_socks(listener, target, expected));
    selector
}

fn socks_selector(
    port: u16,
    mask: &str,
    resources: &Arc<crate::resources::ResourceScope>,
) -> (Arc<ClientProxySelector>, Arc<dyn Resolver>) {
    let rule = crate::config::test_support::from_json(serde_json::json!({
    "masks":mask,"client_proxy":{"address":format!("127.0.0.1:{port}"),"protocol":{"type":"socks"}}
    }))
    .unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![rule],
            resolver.clone(),
            resources,
        )
        .unwrap()
        .with_sniff(true),
    );
    (selector, resolver)
}
async fn greeting(socket: &mut tokio::net::TcpStream, target: NetLocation) {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 3];
    socket.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 1, 0]);
    assert_eq!(
        crate::socks_handler::read_location_direct(socket)
            .await
            .unwrap(),
        target
    );
}
async fn serve_socks(listener: tokio::net::TcpListener, target: NetLocation, expected: Vec<u8>) {
    let (mut socket, _) = listener.accept().await.unwrap();
    greeting(&mut socket, target).await;
    socket
        .write_all(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00greeting")
        .await
        .unwrap();
    let mut payload = Vec::new();
    socket.read_to_end(&mut payload).await.unwrap();
    assert_eq!(payload, expected);
    socket.write_all(b"later").await.unwrap();
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FakeTcpCase {
    Dns,
    Tls,
    Http,
    Plain,
    Unknown,
}

impl FakeTcpCase {
    fn dns_query() -> Vec<u8> {
        use hickory_resolver::proto::{
            op::{Message, Query},
            rr::{Name, RecordType},
        };
        let mut query = Message::query();
        query.metadata.id = 71;
        query.add_query(Query::query(
            Name::from_ascii("adapter.example.").unwrap(),
            RecordType::A,
        ));
        let bytes = query.to_vec().unwrap();
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend(bytes);
        framed
    }
    fn payload(self) -> Vec<u8> {
        match self {
            Self::Tls => crate::sniff::tests::hello(&rustls::version::TLS13, true),
            Self::Http => crate::sniff::tests::http_request(),
            Self::Plain => b"not TLS".to_vec(),
            Self::Dns => Self::dns_query(),
            Self::Unknown => Vec::new(),
        }
    }
    fn local_selector() -> Arc<ClientProxySelector> {
        // Block traffic to the resolver itself while allowing the queried
        // domain. Blocking the query name must return REFUSED before FakeIP.
        let resolver = NetLocationMask::from("198.18.0.1:53").unwrap();
        let name = NetLocationMask::from("adapter.example").unwrap();
        Arc::new(ClientProxySelector::new(vec![
            ConnectRule::new(vec![resolver], ConnectAction::Block),
            ConnectRule::new(vec![name], failed_action(io::ErrorKind::ConnectionRefused)),
        ]))
    }

    async fn proxy(
        self,
        payload: &[u8],
        tasks: &mut JoinSet<()>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> (Arc<ClientProxySelector>, Arc<dyn Resolver>) {
        let mask = match self {
            Self::Tls | Self::Http => "sniff.example",
            Self::Plain => "restored.example",
            _ => {
                return (
                    Self::local_selector(),
                    Arc::new(crate::resolver::NativeResolver::new()),
                );
            }
        };
        socks_target_at(
            payload.to_vec(),
            "restored.example:443",
            mask,
            tasks,
            resources,
        )
        .await
    }
    pub(crate) async fn fixture(
        self,
        tasks: &mut JoinSet<()>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> (
        Arc<ClientProxySelector>,
        Arc<dyn Resolver>,
        NetLocation,
        Vec<u8>,
    ) {
        let payload = self.payload();
        let (selector, resolver) = self.proxy(&payload, tasks, resources).await;
        let context =
            Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
        let target = match self {
            Self::Dns => NetLocation::from_str("198.18.0.1:53", None).unwrap(),
            Self::Unknown => NetLocation::from_str("198.18.0.1:443", None).unwrap(),
            _ => {
                NetLocation::from_ip_addr(context.allocate("restored.example", false).unwrap(), 443)
            }
        };
        let selector = Arc::new(
            Arc::try_unwrap(selector)
                .unwrap()
                .with_fake_dns_context(Some(context))
                .unwrap(),
        );
        (selector, resolver, target, payload)
    }

    pub(crate) fn assert_reply(self, bytes: &[u8]) {
        if self == Self::Dns {
            use hickory_resolver::proto::{op::Message, rr::RData};
            assert!(bytes.len() >= 2);
            assert_eq!(
                u16::from_be_bytes([bytes[0], bytes[1]]) as usize,
                bytes.len() - 2
            );
            let response = Message::from_vec(&bytes[2..]).unwrap();
            assert_eq!(response.metadata.id, 71);
            assert_eq!(response.answers.len(), 1);
            let RData::A(ip) = response.answers[0].data else {
                panic!("not a synthetic answer")
            };
            assert_eq!(ip.0.octets()[0], 198);
            assert_eq!(ip.0.octets()[1] & 254, 18);
        } else {
            assert_eq!(bytes, b"greetinglater");
        }
    }
}
