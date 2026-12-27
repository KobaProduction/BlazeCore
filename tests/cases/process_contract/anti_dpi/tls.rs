use super::*;

pub(super) fn tls_pair() -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_with_options(true, None)
}

pub(super) fn tls_pair_with_options(
    enable_sni: bool,
    max_record_payload: Option<usize>,
) -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_with_version(enable_sni, max_record_payload, &rustls::version::TLS13)
}

pub(super) fn tls_pair_with_version(
    enable_sni: bool,
    max_record_payload: Option<usize>,
    version: &'static rustls::SupportedProtocolVersion,
) -> (TlsConnector, TlsAcceptor, String) {
    tls_pair_for_names(
        &[PROTECTED, ORDINARY],
        enable_sni,
        max_record_payload,
        version,
    )
}

pub(super) fn tls_pair_for_names(
    names: &[&str],
    enable_sni: bool,
    max_record_payload: Option<usize>,
    version: &'static rustls::SupportedProtocolVersion,
) -> (TlsConnector, TlsAcceptor, String) {
    let names = names.iter().copied().map(str::to_owned).collect::<Vec<_>>();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = cert.cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = tls_client(
        provider.clone(),
        certificate.clone(),
        enable_sni,
        max_record_payload,
        version,
    );
    let key = cert.signing_key.serialize_der();
    let server = tls_server(provider, certificate, key, version);
    (
        Arc::new(client).into(),
        Arc::new(server).into(),
        cert.cert.pem(),
    )
}

fn tls_client(
    provider: Arc<rustls::crypto::CryptoProvider>,
    certificate: rustls::pki_types::CertificateDer<'static>,
    enable_sni: bool,
    max_record_payload: Option<usize>,
    version: &'static rustls::SupportedProtocolVersion,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_sni = enable_sni;
    client.max_fragment_size = max_record_payload.map(|len| len + 5);
    client
}

fn tls_server(
    provider: Arc<rustls::crypto::CryptoProvider>,
    certificate: rustls::pki_types::CertificateDer<'static>,
    key: Vec<u8>,
    version: &'static rustls::SupportedProtocolVersion,
) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap()
}

pub(super) async fn serve_https(origin: &TcpListener, acceptor: &TlsAcceptor) {
    let (stream, _) = origin.accept().await.unwrap();
    let mut tls = acceptor.accept(stream).await.unwrap();
    let expected = b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    let mut request = vec![0; expected.len()];
    tls.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected);
    tls.write_all(RESPONSE).await.unwrap();
    tls.shutdown().await.unwrap();
}

pub(super) async fn request_https(proxy: SocketAddr, name: &'static str, connector: &TlsConnector) {
    let stream = socks_connection(proxy, name).await;
    let mut tls = connector
        .connect(name.try_into().unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, RESPONSE);
    tls.shutdown().await.unwrap();
}

pub(super) async fn relay_tls_record(
    gateway: &TcpListener,
    origin: SocketAddr,
    filter: bool,
) -> u16 {
    let (mut inbound, _) = gateway.accept().await.unwrap();
    let mut record_header = [0; 5];
    inbound.read_exact(&mut record_header).await.unwrap();
    assert_eq!(&record_header[..2], &[22, 3]);
    let len = u16::from_be_bytes([record_header[3], record_header[4]]);
    if filter && len > 4 {
        inbound.shutdown().await.unwrap();
        return len;
    }
    let mut outbound = TcpStream::connect(origin).await.unwrap();
    outbound.write_all(&record_header).await.unwrap();
    tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
        .await
        .unwrap();
    len
}
