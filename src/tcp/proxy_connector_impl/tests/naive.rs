use super::*;
use crate::client_proxy_chain::{ClientProxyChain, InitialHopEntry};
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::tls_client_handler::TlsClientHandler;
use std::sync::atomic::AtomicUsize;
use tokio::io::DuplexStream;

#[derive(Debug)]
struct OneTransport {
    stream: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
    connects: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl crate::tcp::socket_connector::SocketConnector for OneTransport {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.connects
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Box::new(self.stream.lock().unwrap().take().ok_or_else(
            || std::io::Error::other("unexpected redundant dial"),
        )?))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[tokio::test]
async fn warm_naive_streams_share_one_socket_and_tls_handshake() {
    check_warm_naive_reuse(false).await;
}

#[tokio::test]
async fn mixed_xhttp_pool_preserves_warm_naive_reuse() {
    check_warm_naive_reuse(true).await;
}

fn configs() -> (Arc<rustls::ClientConfig>, rustls::ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let client_config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    (client_config, server_config)
}
async fn echo(mut receive: h2::RecvStream, mut send: h2::SendStream<bytes::Bytes>) {
    let mut payload = Vec::new();
    while let Some(data) = receive.data().await {
        let data = data.unwrap();
        receive.flow_control().release_capacity(data.len()).unwrap();
        payload.extend_from_slice(&data);
    }
    send.send_data(payload.into(), true).unwrap();
}
async fn serve(peer: DuplexStream, server_config: rustls::ServerConfig) {
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
        .accept(peer)
        .await
        .unwrap();
    let mut h2 = h2::server::handshake(tls).await.unwrap();
    let mut echoes = tokio::task::JoinSet::new();
    while let Some(request) = h2.accept().await {
        let (request, mut respond) = request.unwrap();
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "example.com:443"
        );
        let send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        echoes.spawn(echo(request.into_body(), send));
    }
}

fn naive_proxy(client_config: Arc<rustls::ClientConfig>) -> ProxyConnectorImpl {
    ProxyConnectorImpl {
        target_strategy: Default::default(),
        xhttp: None,
        requires_udp_carrier: false,
        location: NetLocation::from_str("localhost:443", None).unwrap(),
        client_handler: Box::new(TlsClientHandler::new(
            client_config,
            None,
            "localhost".try_into().unwrap(),
            Box::new(NaiveProxyTcpClientHandler::new("user", "pass", false)),
        )),
    }
}

fn xhttp(resources: &Arc<ResourceScope>) -> InitialHopEntry {
    let config = crate::config::test_support::from_json(serde_json::json!({
        "address": "localhost:443",
        "protocol": {"type": "xhttp", "mode": "stream-one", "protocol": {"type": "socks"}}
    }))
    .unwrap();
    InitialHopEntry::Proxy {
        socket: Arc::new(OneTransport {
            stream: std::sync::Mutex::new(None),
            connects: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }),
        proxy: Box::new(
            ProxyConnectorImpl::from_config(config, mock_resolver(), resources)
                .unwrap()
                .unwrap(),
        ),
    }
}

fn build_chain(
    client: DuplexStream,
    proxy: ProxyConnectorImpl,
    connects: Arc<AtomicUsize>,
    mixed: bool,
    resources: &Arc<ResourceScope>,
) -> ClientProxyChain {
    let mut entries = vec![InitialHopEntry::Proxy {
        socket: Arc::new(OneTransport {
            stream: std::sync::Mutex::new(Some(client)),
            connects,
        }),
        proxy: Box::new(proxy),
    }];
    if mixed {
        entries.push(xhttp(resources));
    }
    ClientProxyChain::new(entries, vec![])
}
async fn request(chain: &ClientProxyChain, payload: &[u8]) {
    let target = NetLocation::from_str("example.com:443", None)
        .unwrap()
        .into();
    let mut stream = chain
        .connect_tcp(target, &mock_resolver())
        .await
        .unwrap()
        .client_stream;
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, payload);
}

async fn check_requests(chain: &ClientProxyChain, mixed: bool) {
    for (index, payload) in [b"cold request".as_slice(), b"warm request"]
        .into_iter()
        .enumerate()
    {
        request(chain, payload).await;
        if mixed && index == 0 {
            let target = NetLocation::from_str("example.com:443", None)
                .unwrap()
                .into();
            assert!(chain.connect_tcp(target, &mock_resolver()).await.is_err());
        }
    }
}

async fn check_warm_naive_reuse(mixed: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_config, server_config) = configs();
    let (client, peer) = tokio::io::duplex(4096);
    let peer = tokio::spawn(serve(peer, server_config));
    let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let proxy = naive_proxy(client_config);
    let chain = build_chain(client, proxy, connects.clone(), mixed, &resources);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        check_requests(&chain, mixed),
    )
    .await
    .unwrap();
    assert_eq!(connects.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(chain);
    peer.abort();
    let _ = peer.await;
}
