use super::*;
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct Encrypted(Arc<RawDnsExchange>);
impl Resolver for Encrypted {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> ResolveFuture {
        panic!("Fake DNS forwarding must use raw exchange, not lookup")
    }
    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        let raw = self.0.clone();
        Box::pin(async move { raw.exchange(bytes).await })
    }
    fn exchange_with_deadline(
        &self,
        bytes: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        let raw = self.0.clone();
        Box::pin(async move { raw.exchange_with_deadline(bytes, deadline).await })
    }
}
use crate::dns::DnsContext;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
type Case = (&'static str, RecordType, ResponseCode);
type Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
pub(super) async fn forward() {
    tokio::time::timeout(Duration::from_secs(10), exercise())
        .await
        .unwrap();
}
fn tls() -> (TlsAcceptor, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["dns.example".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    (acceptor, roots)
}
fn client(address: std::net::SocketAddr, roots: rustls::RootCertStore) -> RawDnsExchange {
    let mut raw = exchange(address, true);
    let mut config = ConnectionConfig::tls("dns.example".into());
    config.port = address.port();
    raw.upstreams[0].config = config;
    raw.context = PoolContext::new(
        ResolverOpts::default(),
        TlsConfig {
            config: rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        },
    );
    raw
}
async fn exercise() {
    let (acceptor, roots) = tls();
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address =
        std::net::SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let raw = client(address, roots);
    let calls = Arc::new(AtomicUsize::new(0));
    let exchanges = calls.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        serve(listener, acceptor, exchanges, stopped).await;
    }));
    let context =
        crate::dns::DnsContext::new(Default::default(), Arc::new(Encrypted(Arc::new(raw))))
            .unwrap();
    verify(&context, &calls).await;
    stop.send(()).unwrap();
    server.await.unwrap();
}
async fn verify(context: &DnsContext, calls: &AtomicUsize) {
    for tcp in [false, true] {
        for (index, case) in cases().into_iter().enumerate() {
            check(context, calls, tcp, index, case).await;
        }
    }
}
async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    exchanges: Arc<AtomicUsize>,
    stopped: tokio::sync::oneshot::Receiver<()>,
) {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut stream = acceptor.accept(tcp).await.unwrap();
    for _ in 0..6 {
        answer(&mut stream, &exchanges).await;
    }
    stopped.await.unwrap();
}
async fn answer(stream: &mut Stream, exchanges: &AtomicUsize) {
    let len = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    let query = Message::from_vec(&bytes).unwrap();
    assert_eq!(query.queries[0].query_type, RecordType::TXT);
    let name = query.queries[0].name().clone();
    let mut reply = query.into_response();
    fill(&mut reply, name);
    exchanges.fetch_add(1, Ordering::SeqCst);
    let bytes = reply.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
}
fn fill(reply: &mut Message, name: Name) {
    match name.to_ascii().as_str() {
        "text.example." => {
            reply.add_answer(Record::from_rdata(
                name,
                30,
                RData::TXT(rdata::TXT::new(vec!["encrypted answer".into()])),
            ));
        }
        "missing.example." => reply.metadata.response_code = ResponseCode::NXDomain,
        "poison.example." => {
            reply.add_additional(Record::from_rdata(
                name,
                30,
                RData::A(rdata::A::new(198, 18, 0, 9)),
            ));
        }
        name => panic!("unexpected forwarded name {name}"),
    }
}
fn cases() -> [Case; 4] {
    [
        ("synth.example.", RecordType::A, ResponseCode::NoError),
        ("text.example.", RecordType::TXT, ResponseCode::NoError),
        ("missing.example.", RecordType::TXT, ResponseCode::NXDomain),
        ("poison.example.", RecordType::TXT, ResponseCode::ServFail),
    ]
}
async fn check(context: &DnsContext, calls: &AtomicUsize, tcp: bool, index: usize, case: Case) {
    let (name, kind, expected) = case;
    let before = calls.load(Ordering::SeqCst);
    let mut request = Message::query();
    request.metadata.id = 90 + index as u16;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    let query = request.to_vec().unwrap();
    let bytes = context.exchange(query, tcp).await.unwrap().unwrap();
    let reply = Message::from_vec(&bytes).unwrap();
    assert_eq!(reply.metadata.id, request.metadata.id);
    assert_eq!(reply.queries, request.queries);
    assert_eq!(reply.metadata.response_code, expected);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        before + usize::from(kind != RecordType::A)
    );
    assert_answer(context, &reply, kind, expected);
}
fn assert_answer(context: &DnsContext, reply: &Message, kind: RecordType, expected: ResponseCode) {
    if kind == RecordType::A {
        let RData::A(ip) = reply.answers[0].data else {
            panic!("missing synthetic A")
        };
        assert!(context.contains(ip.0.into()));
    } else if expected == ResponseCode::NoError {
        assert_eq!(
            reply.answers[0].data,
            RData::TXT(rdata::TXT::new(vec!["encrypted answer".into()]))
        );
    } else {
        assert!(reply.answers.is_empty());
        assert!(reply.additionals.is_empty());
    }
}
