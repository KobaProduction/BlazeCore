use super::*;
use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::dns::ProxyRuntimeProvider;
use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::runtime::RuntimeProvider,
    proto::rr::{RData, rdata::A},
};
use tokio_rustls::TlsAcceptor;
trait TestIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TestIo for T {}
type TunnelResolver = hickory_resolver::Resolver<ProxyRuntimeProvider>;

async fn ipv6_tunnel(resources: &Arc<ResourceScope>) -> (Prepared, Running) {
    let reservation = std::net::UdpSocket::bind("[::]:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    let mut raw: serde_json::Value = serde_json::from_str(&pair_config(port)).unwrap();
    raw[0]["address"] = serde_json::json!(format!("[::]:{port}"));
    raw[1]["client_chains"][0]["address"] = serde_json::json!(format!("[::1]:{port}"));
    let mut configs = validate(&serde_json::to_string(&raw).unwrap()).unwrap();
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    drop(reservation);
    let mut dns = DnsRegistry::new(resources);
    let mut running = Running::default();
    prepared.start(&mut dns, &mut running).await.unwrap();
    (prepared, running)
}
async fn tcp_provider(prepared: &Prepared, resources: &Arc<ResourceScope>) -> ProxyRuntimeProvider {
    let provider = crate::dns::ProxyRuntimeProvider::with_bootstrap(
        Arc::new(ClientChainGroup::new(vec![ClientProxyChain::new(
            vec![InitialHopEntry::Wireguard(
                prepared.endpoints[CLIENT].connector.clone(),
            )],
            vec![],
        )])),
        Arc::new(NativeResolver::new()),
        Duration::from_secs(2),
        resources,
    );
    assert_tcp_only(&provider).await;
    provider
}
async fn assert_tcp_only(provider: &ProxyRuntimeProvider) {
    assert!(
        provider
            .bind_udp(
                "0.0.0.0:0".parse().unwrap(),
                "127.0.0.1:53".parse().unwrap()
            )
            .await
            .is_err()
    );
    assert!(provider.quic_binder().is_none());
}
fn certificates() -> (TlsAcceptor, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"h2".to_vec(), b"dot".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
    (acceptor, roots)
}
async fn read_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut query = Vec::new();
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        query.extend_from_slice(&data);
    }
    query
}
async fn respond(body: h2::RecvStream, mut response: h2::server::SendResponse<bytes::Bytes>) {
    let query = read_body(body).await;
    let bytes = dns_answer(&query);
    let mut send = response
        .send_response(
            http::Response::builder()
                .header("content-type", "application/dns-message")
                .header("content-length", bytes.len())
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    send.send_data(bytes.into(), true).unwrap();
    std::future::pending::<()>().await;
}
async fn serve_https(stream: Box<dyn TestIo>) {
    let mut connection = h2::server::handshake(stream).await.unwrap();
    let (request, response) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.uri().path(), "/dns-query");
    let body = request.into_body();
    tokio::select! { _=respond(body,response)=>{},_=connection.accept()=>{}}
}
async fn serve_stream(mut stream: Box<dyn TestIo>) {
    let length = stream.read_u16().await.unwrap() as usize;
    let mut query = vec![0; length];
    stream.read_exact(&mut query).await.unwrap();
    let bytes = dns_answer(&query);
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
    std::future::pending::<()>().await;
}
async fn serve(listener: TcpListener, mode: u8, acceptor: TlsAcceptor) {
    let (stream, _) = listener.accept().await.unwrap();
    let stream: Box<dyn TestIo> = if mode == 0 {
        Box::new(stream)
    } else {
        Box::new(acceptor.accept(stream).await.unwrap())
    };
    if mode == 2 {
        serve_https(stream).await;
    } else {
        serve_stream(stream).await;
    }
}
fn server_config(mode: u8, port: u16) -> ResolverConfig {
    let mut connection = match mode {
        0 => ConnectionConfig::tcp(),
        1 => ConnectionConfig::tls("localhost".into()),
        _ => ConnectionConfig::https("localhost".into(), Some("/dns-query".into())),
    };
    connection.port = port;
    ResolverConfig::from_parts(
        None,
        vec![],
        vec![NameServerConfig::new(
            "127.0.0.1".parse().unwrap(),
            true,
            vec![connection],
        )],
    )
}
async fn lookup(
    config: ResolverConfig,
    provider: &ProxyRuntimeProvider,
    roots: &rustls::RootCertStore,
) -> TunnelResolver {
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let resolver = hickory_resolver::Resolver::builder_with_config(config, provider.clone())
        .with_tls_config(tls)
        .build()
        .unwrap();
    let result = resolver.ipv4_lookup("wireguard.test.").await.unwrap();
    assert_eq!(result.answers()[0].data, RData::A(A::new(192, 0, 2, 42)));
    resolver
}
async fn check_transports(provider: ProxyRuntimeProvider, running: &mut Running) {
    let (acceptor, roots) = certificates();
    let mut servers = JoinSet::new();
    let mut resolvers = Vec::new();
    for mode in 0..3 {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        servers.spawn(serve(listener, mode, acceptor.clone()));
        let config = server_config(mode, port);
        resolvers.push(lookup(config, &provider, &roots).await);
    }
    running.stop().await;
    for resolver in resolvers {
        assert!(resolver.ipv4_lookup("after-stop.test.").await.is_err());
    }
}
#[tokio::test]
async fn wireguard_dns_tcp_dot_doh_use_the_tunnel_and_fail_closed_after_stop() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(20), async {
        let (prepared, mut running) = ipv6_tunnel(&resources).await;
        let provider = tcp_provider(&prepared, &resources).await;
        check_transports(provider, &mut running).await;
    })
    .await
    .unwrap();
}
