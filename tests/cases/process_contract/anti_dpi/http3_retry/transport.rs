use super::*;

pub(in super::super) fn client(ca: &str, group: NamedGroup, ip: IpAddr) -> quinn::Endpoint {
    client_configured(ca, group, ip, None, |_| {})
}

pub(in super::super) fn client_configured(
    ca: &str,
    group: NamedGroup,
    ip: IpAddr,
    token_store: Option<Arc<dyn quinn_proto::TokenStore>>,
    configure: impl FnOnce(&mut rustls::ClientConfig),
) -> quinn::Endpoint {
    let mut tls = client_tls(ca, group);
    if token_store.is_some() {
        tls.resumption = rustls::client::Resumption::disabled();
    }
    configure(&mut tls);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    if let Some(token_store) = token_store {
        config.token_store(token_store);
    }
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(INITIAL_MTU)
        .min_mtu(INITIAL_MTU)
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    client_endpoint(ip, config)
}

fn client_tls(ca: &str, group: NamedGroup) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
        .unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|supported| supported.name() == group);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls
}

fn client_endpoint(ip: IpAddr, config: quinn::ClientConfig) -> quinn::Endpoint {
    // Keep an explicit IPv6 loopback bind single-family on Winsock.
    let socket = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    endpoint
}

pub(in super::super) async fn get(
    endpoint: &quinn::Endpoint,
    bridge: SocketAddr,
    origin: SocketAddr,
    expected_body: &[u8],
) {
    let connection = endpoint.connect(bridge, PROTECTED).unwrap().await.unwrap();
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await
    }));
    let request = get_request(origin);
    let mut stream = client.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    check_response(stream, expected_body).await;
}

async fn check_response(mut stream: ResponseStream, expected_body: &[u8]) {
    loop {
        let response = stream.recv_response().await.unwrap();
        if !response.status().is_informational() {
            assert_eq!(response.status(), http::StatusCode::OK);
            break;
        }
    }
    let mut body = Vec::new();
    while body.len() < expected_body.len() {
        let mut data = stream
            .recv_data()
            .await
            .unwrap()
            .expect("missing response body");
        let length = data.remaining();
        body.extend_from_slice(&data.copy_to_bytes(length));
    }
    assert_eq!(body, expected_body);
}

fn get_request(origin: SocketAddr) -> http::Request<()> {
    http::Request::builder()
        .method(http::Method::GET)
        .uri(format!(
            "https://{PROTECTED}:{}/test?phase=http3",
            origin.port()
        ))
        .body(())
        .unwrap()
}

type ResponseStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
