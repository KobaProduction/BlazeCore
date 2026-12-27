use super::*;
use crate::dns::hickory_resolver::Route;
use crate::dns::hickory_resolver::{HickoryResolver, HickoryResolverOptions};
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use std::net::SocketAddr;
use tokio::net::{TcpListener, UdpSocket};

struct Case {
    silent: bool,
    caller_deadline: bool,
    synthetic: bool,
}
pub(super) async fn survives() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for silent in [false, true] {
        for caller_deadline in [false, true] {
            for synthetic in [false, true] {
                Case {
                    silent,
                    caller_deadline,
                    synthetic,
                }
                .exercise(&resources)
                .await;
            }
        }
    }
}
impl Case {
    async fn exercise(&self, resources: &Arc<ResourceScope>) {
        let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
        let addr = udp.local_addr().unwrap();
        let tcp = self.silent.then_some(tcp);
        let server = tokio::spawn(partial(tcp, udp, self.synthetic));
        let resolver = resolver(addr, resources);
        self.check(&resolver).await;
        server.abort();
        let _ = server.await;
    }
    async fn check(&self, resolver: &Arc<dyn Resolver>) {
        let caller_deadline = self.caller_deadline;
        let query = request();
        let start = tokio::time::Instant::now();
        let result = if caller_deadline {
            resolver
                .exchange_with_deadline(query.to_vec().unwrap(), start + Duration::from_millis(150))
        } else {
            resolver.exchange(query.to_vec().unwrap())
        };
        let result = tokio::time::timeout(Duration::from_secs(2), result)
            .await
            .unwrap();
        self.expect(result, &query);
        assert!(start.elapsed() < Duration::from_millis(if caller_deadline { 250 } else { 600 }));
    }
    fn expect(&self, result: io::Result<Vec<u8>>, query: &Message) {
        if self.synthetic {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        } else {
            let response = Message::from_vec(&result.unwrap()).unwrap();
            assert!(response.metadata.truncation);
            assert_eq!(response.metadata.id, query.metadata.id);
            assert_eq!(response.queries, query.queries);
            assert_eq!(response.answers.len(), 1);
        }
    }
}
async fn partial(tcp: Option<TcpListener>, udp: UdpSocket, synthetic: bool) {
    let mut bytes = [0; 2048];
    let (len, peer) = udp.recv_from(&mut bytes).await.unwrap();
    let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
    fill(&mut response, synthetic);
    udp.send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    if let Some(tcp) = tcp {
        let (mut stream, _) = tcp.accept().await.unwrap();
        read_tcp(&mut stream).await;
        std::future::pending::<()>().await;
    }
}
fn fill(response: &mut Message, synthetic: bool) {
    response.metadata.truncation = true;
    response.add_answer(Record::from_rdata(
        response.queries[0].name.clone(),
        42,
        RData::TXT(rdata::TXT::new(vec!["partial".into()])),
    ));
    if synthetic {
        response.add_additional(Record::from_rdata(
            response.queries[0].name.clone(),
            42,
            RData::A(rdata::A("198.18.0.5".parse().unwrap())),
        ));
    }
}
fn route(resources: &Arc<ResourceScope>) -> Route {
    let bootstrap: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    Route::new(
        Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
            bootstrap.clone(),
            resources,
        )),
        bootstrap,
    )
}
fn resolver(addr: SocketAddr, resources: &Arc<ResourceScope>) -> Arc<dyn Resolver> {
    let mut udp_config = ConnectionConfig::udp();
    udp_config.port = addr.port();
    let mut tcp_config = ConnectionConfig::tcp();
    tcp_config.port = addr.port();
    let resolver = HickoryResolver::build_pooled(
        vec![(addr.ip(), udp_config), (addr.ip(), tcp_config)],
        route(resources),
        HickoryResolverOptions {
            request_timeout: Some(Duration::from_millis(300)),
            attempts: 1,
            ..Default::default()
        },
        "partial reply test".into(),
        resources,
    )
    .unwrap();
    crate::dns::guard::real_only(
        Arc::new(resolver),
        vec!["198.18.0.0/15".parse().unwrap()].into(),
    )
}
pub(super) async fn retries() {
    let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
    let addr = udp.local_addr().unwrap();
    let mut raw = exchange(addr, false);
    let mut config = ConnectionConfig::tcp();
    config.port = addr.port();
    raw.upstreams.push(Upstream {
        server_index: 0,
        ip: addr.ip(),
        config,
        connection: Mutex::new(None),
    });
    let server = tokio::spawn(complete(tcp, udp));
    let response =
        Message::from_vec(&raw.exchange(request().to_vec().unwrap()).await.unwrap()).unwrap();
    assert!(!response.metadata.truncation);
    assert_eq!(response.answers.len(), 1);
    server.await.unwrap();
}
async fn complete(tcp: TcpListener, udp: UdpSocket) {
    let mut bytes = [0; 2048];
    let (len, peer) = udp.recv_from(&mut bytes).await.unwrap();
    let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
    response.metadata.truncation = true;
    udp.send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let (mut stream, _) = tcp.accept().await.unwrap();
    let mut response = read_tcp(&mut stream).await.into_response();
    response.add_answer(Record::from_rdata(
        response.queries[0].name.clone(),
        42,
        RData::TXT(rdata::TXT::new(vec!["complete".into()])),
    ));
    write_tcp(&mut stream, response).await;
}
