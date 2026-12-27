use super::*;
use bytes::Buf;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ProtocolConfig, ResolverConfig,
};
use hickory_resolver::net::h3::h3_server::H3Server;
use hickory_resolver::proto::op::{Message, MessageType};
use hickory_resolver::proto::rr::{RData, Record, rdata::A};

type Client = hickory_resolver::Resolver<ProxyRuntimeProvider>;
pub(super) async fn lookup() {
    let resources = quic_scope();
    let (mut server, roots) = server().await;
    let resolver = resolver(server.local_addr().unwrap().port(), roots, &resources);
    let answer = RData::A(A::new(192, 0, 2, 42));
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let serving = serve(&mut server, &answer, done_rx);
    let lookup = lookup_answer(&resolver, &answer, &resources, done_tx);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serving, lookup)
    })
    .await
    .unwrap();
    drop((resolver, server));
    released(&resources).await;
}
async fn server() -> (H3Server, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = H3Server::with_socket_and_tls_config(
        tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap(),
        Arc::new(tls),
    )
    .unwrap();
    (server, roots)
}
fn config(port: u16) -> ResolverConfig {
    let mut connection_config = ConnectionConfig::new(ProtocolConfig::H3 {
        server_name: "localhost".into(),
        path: "/dns-query".into(),
        disable_grease: true,
    });
    connection_config.port = port;
    ResolverConfig::from_parts(
        None,
        vec![],
        vec![NameServerConfig::new(
            "127.0.0.1".parse().unwrap(),
            true,
            vec![connection_config],
        )],
    )
}
fn resolver(port: u16, roots: rustls::RootCertStore, resources: &Arc<ResourceScope>) -> Client {
    let bootstrap = Arc::new(NativeResolver::new());
    let provider = ProxyRuntimeProvider::with_bootstrap(
        Arc::new(build_direct_chain_group(bootstrap.clone(), resources)),
        bootstrap,
        Duration::from_secs(5),
        resources,
    );
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    hickory_resolver::Resolver::builder_with_config(config(port), provider)
        .with_tls_config(tls)
        .build()
        .unwrap()
}
fn response(body: &[u8], answer: &RData) -> Vec<u8> {
    let mut response = Message::from_vec(body).unwrap();
    response.metadata.message_type = MessageType::Response;
    response.add_answer(Record::from_rdata(
        response.queries[0].name().clone(),
        60,
        answer.clone(),
    ));
    response.to_vec().unwrap()
}
fn headers(length: usize) -> http::Response<()> {
    http::Response::builder()
        .header("content-type", "application/dns-message")
        .header("content-length", length)
        .body(())
        .unwrap()
}
async fn serve(server: &mut H3Server, answer: &RData, done_rx: tokio::sync::oneshot::Receiver<()>) {
    let (mut connection, _) = server.accept().await.unwrap().unwrap();
    let (request, mut stream) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.uri().path(), "/dns-query");
    let respond = async {
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        let body = response(&body, answer);
        stream.send_response(headers(body.len())).await.unwrap();
        stream.send_data(body.into()).await.unwrap();
        stream.finish().await.unwrap();
        done_rx.await.unwrap();
    };
    tokio::select! {
        _ = respond => {},
        _ = connection.accept() => panic!("unexpected extra H3 request or closure"),
    }
}
async fn released(resources: &Arc<ResourceScope>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while resources.snapshot().quic_buffer_bytes.active != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

async fn lookup_answer(
    resolver: &Client,
    answer: &RData,
    resources: &ResourceScope,
    done_tx: tokio::sync::oneshot::Sender<()>,
) {
    let result = resolver.ipv4_lookup("memory.test.").await.unwrap();
    assert_eq!(&result.answers()[0].data, answer);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 16 << 20);
    done_tx.send(()).unwrap();
}
