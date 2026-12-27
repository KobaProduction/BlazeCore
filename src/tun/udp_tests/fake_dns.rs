use super::*;
use crate::dns::fake_ip::{FakeIpOptions, HttpsRecords};
use crate::dns::{DnsContext, FakeDnsResolver};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::sync::atomic::{AtomicUsize, Ordering};

// One delayed upstream answer followed by two local responses on the same UDP flow.
const QUERIES: [RecordType; 3] = [RecordType::HTTPS, RecordType::A, RecordType::TXT];

fn question(kind: RecordType) -> Query {
    Query::query(Name::from_ascii("raw-fd.example.").unwrap(), kind)
}

#[derive(Debug, Default)]
struct FakeDnsTestResolver {
    exchanges: AtomicUsize,
}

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
        assert_eq!(self.exchanges.fetch_add(1, Ordering::SeqCst), 0);
        let mut message = Message::from_vec(&bytes).unwrap().into_response();
        assert_eq!(message.queries.len(), 1);
        assert_eq!(message.queries[0], question(RecordType::HTTPS));
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            message.metadata.response_code = ResponseCode::NXDomain;
            Ok(message.to_vec().unwrap())
        })
    }
}
pub(super) fn resolver() -> Arc<dyn Resolver> {
    let real: Arc<dyn Resolver> = Arc::new(FakeDnsTestResolver::default());
    let options = FakeIpOptions {
        https_records: HttpsRecords::Forward,
        ..Default::default()
    };
    let context = Arc::new(DnsContext::new(options, real.clone()).unwrap());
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
    for kind in QUERIES {
        let mut query = Message::query();
        query.metadata.id = 13;
        query.add_query(question(kind));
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
    for kind in QUERIES {
        let n = wire.recv(&mut packet).await.unwrap();
        let answer_bytes = &packet[28..n];
        check_reply(&packet[..n], dns_target, source, answer_bytes, false);
        let answer = Message::from_vec(answer_bytes).unwrap();
        check_answer(&answer, kind);
        if kind == RecordType::A {
            let RData::A(address) = answer.answers[0].data else {
                panic!("expected a synthetic IPv4 address")
            };
            synthetic = Some(address.0);
        }
    }
    synthetic.unwrap()
}

fn check_answer(answer: &Message, kind: RecordType) {
    assert_eq!(answer.metadata.id, 13);
    assert_eq!(answer.queries.len(), 1);
    assert_eq!(answer.queries[0], question(kind));
    let code = if kind == RecordType::HTTPS {
        ResponseCode::NXDomain
    } else {
        ResponseCode::NoError
    };
    assert_eq!(answer.metadata.response_code, code);
    assert_eq!(answer.answers.len(), usize::from(kind == RecordType::A));
}
