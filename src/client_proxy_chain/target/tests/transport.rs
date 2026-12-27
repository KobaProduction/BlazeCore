use super::*;

mod greeting;
use crate::{
    config::{ResolvedClientConfig, ResolvedClientHop},
    option_util::OneOrSome,
    resources::ResourceScope,
    tcp::chain_builder::build_client_proxy_chain,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Debug)]
struct Bootstrap(Vec<SocketAddr>);

impl Resolver for Bootstrap {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(location.address().hostname(), Some("edge.test"));
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

#[derive(Clone, Debug)]
struct Routes {
    bootstrap: Arc<Bootstrap>,
    answers: Arc<Answers>,
    selected: Option<DnsRoute>,
}

impl Resolver for Routes {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(self.selected, Some(DnsRoute::Proxy));
        assert_eq!(location, host().location());
        self.answers.resolve_location(location)
    }

    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        Some(Arc::new(Self {
            selected: Some(route),
            ..self.clone()
        }))
    }

    fn proxy_bootstrap(&self) -> Option<Arc<dyn Resolver>> {
        Some(self.bootstrap.clone())
    }
}

struct Fixture {
    listener: TcpListener,
    resolver: Arc<dyn Resolver>,
    answers: Arc<Answers>,
    resources: Arc<ResourceScope>,
}

impl Fixture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working = listener.local_addr().unwrap();
        let refused = SocketAddr::new([127, 0, 0, 2].into(), working.port());
        let answers = Arc::new(Answers::single_family(false));
        let resolver = Arc::new(Routes {
            bootstrap: Arc::new(Bootstrap(vec![refused, working])),
            answers: answers.clone(),
            selected: None,
        });
        Self {
            listener,
            resolver,
            answers,
            resources: crate::resources::test_support::new_scope(Default::default()),
        }
    }

    fn chain(&self, strategy: TargetStrategy) -> ClientProxyChain {
        let mut config: ResolvedClientConfig = crate::config::test_support::from_json_str(
            r#"{"address":"edge.test:1080","protocol":{"type":"socks","udp_mode":"uot_v2"}}"#,
        )
        .unwrap();
        config.target_strategy = strategy;
        build_client_proxy_chain(
            OneOrSome::One(ResolvedClientHop::Single(config)),
            self.resolver.clone(),
            &self.resources,
        )
    }

    async fn accept(&self) -> TcpStream {
        let (mut socket, _) = self.listener.accept().await.unwrap();
        expect(&mut socket, &[5, 1, 0]).await;
        socket.write_all(&[5, 0]).await.unwrap();
        expect(&mut socket, &[5, 1, 0]).await;
        socket
    }

    async fn tcp(&self, strategy: TargetStrategy, expected: &[u8]) {
        let chain = self.chain(strategy);
        let peer = async {
            let mut socket = self.accept().await;
            expect(&mut socket, expected).await;
            acknowledge(&mut socket).await;
        };
        let (result, ()) = tokio::join!(chain.connect_tcp(host(), &self.resolver), peer);
        result.unwrap();
    }

    async fn udp(&self) {
        let chain = self.chain(ForceIP);
        let peer = async {
            let mut socket = self.accept().await;
            expect(&mut socket, &[3]).await;
            let len = socket.read_u8().await.unwrap() as usize;
            socket.read_exact(&mut vec![0; len + 2]).await.unwrap();
            acknowledge(&mut socket).await;
            expect(&mut socket, &[1]).await;
            expect(&mut socket, IP).await;
        };
        let open = chain.connect_udp_bidirectional(&self.resolver, host());
        let (result, ()) = tokio::join!(open, peer);
        result.unwrap();
    }
}

const IP: &[u8] = &[1, 192, 0, 2, 1, 1, 187];
const NAME: &[u8] = b"\x03\x08app.test\x01\xbb";

async fn acknowledge(socket: &mut TcpStream) {
    socket
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
}

async fn expect(socket: &mut TcpStream, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    socket.read_exact(&mut actual).await.unwrap();
    assert_eq!(&actual, expected);
}

#[tokio::test]
async fn socks_uses_bootstrap_candidates_and_transmits_selected_destination() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::start().await;
        fixture.tcp(AsIs, NAME).await;
        assert!(fixture.answers.observed().is_empty());
        fixture.tcp(ForceIP, IP).await;
        assert_eq!(fixture.answers.observed(), [None]);
        fixture.udp().await;
        assert_eq!(fixture.answers.observed(), [None]);
    })
    .await
    .expect("proxy fallback failed to complete");
}

#[tokio::test]
async fn obsolete_proxy_attempt_is_cancelled_and_pool_key_changes() {
    timeout(Duration::from_secs(5), async {
        let fixture = Fixture::start().await;
        fixture.resources.network_revision().monitor_started();
        let chain = fixture.chain(AsIs);
        let path = chain.select(false).unwrap();
        let route = path.selected_route(&fixture.resolver);
        let key = || route.prefix(host()).route_key().clone();
        let before = key();
        let open = chain.connect_tcp(host(), &fixture.resolver);
        let change = async {
            let socket = fixture.accept().await;
            fixture.resources.network_revision().advance();
            socket
        };
        let (result, _socket) = tokio::join!(open, change);
        assert!(result.is_err());
        assert_ne!(before, key());
    })
    .await
    .expect("old network attempt did not retire");
}
