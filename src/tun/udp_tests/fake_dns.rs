use super::*;
use crate::dns::{DnsContext, FakeDnsResolver};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
#[derive(Debug)]
struct FakeDnsTestResolver;

impl Resolver for FakeDnsTestResolver {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().hostname(), Some("raw-fd.example"));
        let port = location.port();
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
    }

    fn exchange(&self, bytes: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut message = hickory_resolver::proto::op::Message::from_vec(&bytes)
                .unwrap()
                .into_response();
            message.metadata.response_code = hickory_resolver::proto::op::ResponseCode::NXDomain;
            Ok(message.to_vec().unwrap())
        })
    }
}
pub(super) fn resolver() -> Arc<dyn Resolver> {
    let real: Arc<dyn Resolver> = Arc::new(FakeDnsTestResolver);
    let context = Arc::new(DnsContext::new(Default::default(), real.clone()).unwrap());
    let resolver: Arc<dyn Resolver> = Arc::new(FakeDnsResolver::new(real, context));
    resolver
}
pub(super) async fn exchange(wire: &AsyncDatagram) {
    let source = "10.23.0.2:12001".parse().unwrap();
    let dns_target = "198.18.0.1:53".parse().unwrap();
    send_queries(wire, source, dns_target).await;
    let synthetic = read_answers(wire, source, dns_target).await;
    let mut packet = [0; 4096];
    let echo = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = SocketAddr::new(synthetic.into(), echo.local_addr().unwrap().port());
    wire.send(&request(source, target, b"request", false))
        .await
        .unwrap();
    let mut payload = [0; 64];
    let (n, peer) = echo.recv_from(&mut payload).await.unwrap();
    assert_eq!(&payload[..n], b"request");
    echo.send_to(b"response", peer).await.unwrap();
    let n = wire.recv(&mut packet).await.unwrap();
    check_reply(&packet[..n], target, source, b"response", false);
}
async fn send_queries(wire: &AsyncDatagram, source: SocketAddr, dns_target: SocketAddr) {
    for kind in [RecordType::TXT, RecordType::A] {
        let mut query = Message::query();
        query.metadata.id = 13;
        query.add_query(Query::query(
            Name::from_ascii("raw-fd.example.").unwrap(),
            kind,
        ));
        wire.send(&request(
            source,
            dns_target,
            &query.to_vec().unwrap(),
            false,
        ))
        .await
        .unwrap();
    }
}
async fn read_answers(
    wire: &AsyncDatagram,
    source: SocketAddr,
    dns_target: SocketAddr,
) -> Ipv4Addr {
    let mut packet = [0; 4096];
    let mut synthetic = None;
    for kind in [RecordType::TXT, RecordType::A] {
        let n = wire.recv(&mut packet).await.unwrap();
        let answer_bytes = &packet[28..n];
        check_reply(&packet[..n], dns_target, source, answer_bytes, false);
        let answer = Message::from_vec(answer_bytes).unwrap();
        assert_eq!(answer.metadata.id, 13);
        if kind == RecordType::A {
            let RData::A(address) = answer.answers[0].data else {
                panic!()
            };
            synthetic = Some(address.0);
        } else {
            assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
        }
    }
    synthetic.unwrap()
}
