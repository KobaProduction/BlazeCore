use super::*;

use tokio::net::{TcpListener, TcpStream};
fn server_config(
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )
        .unwrap()
}
fn trusted_pair() -> (rustls::ClientConfig, tokio_rustls::TlsAcceptor) {
    let certificate = rcgen::generate_simple_self_signed(vec!["probe.invalid".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = server_config(&certificate, provider);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    (tls, acceptor)
}
type Case = (u16, &'static str, bool);
async fn read_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
        assert!(header.len() < 4096);
    }
    header
}
fn check_headers(header: &[u8]) {
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut request = httparse::Request::new(&mut headers);
    assert!(request.parse(header).unwrap().is_complete());
    assert_eq!(request.method, Some("HEAD"));
    assert_eq!(request.path, Some("/generate_204?x=1"));
    assert_eq!(request.version, Some(1));
    check_values(request.headers);
}
fn check_values(headers: &[httparse::Header<'_>]) {
    for (name, value) in [
        ("host", b"probe.invalid:8443".as_slice()),
        ("connection", b"close".as_slice()),
    ] {
        assert_eq!(
            headers
                .iter()
                .find(|field| field.name.eq_ignore_ascii_case(name))
                .unwrap()
                .value,
            value
        );
    }
}
async fn serve(listener: &TcpListener, acceptor: &tokio_rustls::TlsAcceptor, cases: &[Case]) {
    for (status, _, _) in cases {
        let (mut stream, _) = listener.accept().await.unwrap();
        establish_tunnel(&mut stream).await;
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("probe.invalid"));
        check_headers(&read_head(&mut stream).await);
        let response = format!(
            "HTTP/1.1 {status} Test\r\n\
                        Location: https://redirect.invalid/\r\n\
                        Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }
}

async fn establish_tunnel(stream: &mut TcpStream) {
    let header = read_head(stream).await;
    assert!(header.starts_with(b"CONNECT probe.invalid:8443 HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
}
fn proxy(listener: &TcpListener) -> Generation {
    let mut catalog = catalog();
    catalog.nodes.insert(
        "http".into(),
        CatalogNode::Leaf(Box::new(
            crate::config::test_support::from_json(json!({
                "address":format!("127.0.0.1:{}", listener.local_addr().unwrap().port()),
                "protocol":{"type":"http"}
            }))
            .unwrap(),
        )),
    );
    generation(catalog, Arc::new(Answers(Vec::new())))
}
fn status_query(expected: &str) -> ProbeQuery {
    ProbeQuery::parse(
        &HashMap::from([
            (
                "url".into(),
                "https://probe.invalid:8443/generate_204?x=1".into(),
            ),
            ("timeout".into(), "1000".into()),
            ("expected".into(), expected.into()),
        ]),
        false,
    )
    .unwrap()
}
async fn check_statuses(generation: Generation, tls: rustls::ClientConfig, cases: [Case; 4]) {
    for (status, expected, satisfied) in cases {
        let query = status_query(expected);
        let observed = request_with_tls_config(&generation, "http", &query, || tls.clone())
            .await
            .unwrap();
        assert!(observed.delay > 0);
        assert_eq!(observed.status, Some(status));
        assert_eq!(observed.satisfied, satisfied, "expected={expected}");
    }
}
pub(super) async fn trusted() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let (tls, acceptor) = trusted_pair();
        let cases = [
            (204, "*", true),
            (204, "200", false),
            (204, "200-299", true),
            (302, "300-399", true),
        ];
        let server = serve(&listener, &acceptor, &cases);
        let client = check_statuses(proxy(&listener), tls, cases);
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
async fn untrusted_handshake(stream: TcpStream, config: rustls::ServerConfig) {
    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    assert!(
        crate::crypto::CryptoTlsStream::handshake(
            stream,
            crate::crypto::TlsConnection::new(connection),
            crate::crypto::TlsReadMode::Stream,
            &[],
        )
        .await
        .is_err()
    );
}
async fn reject(listener: &TcpListener, config: rustls::ServerConfig) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"CONNECT probe.invalid:443 HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    untrusted_handshake(stream, config).await;
}
pub(super) async fn untrusted() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["probe.invalid".into()]).unwrap();
        let config = server_config(
            &certificate,
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        );
        let server = reject(&listener, config);
        let generation = proxy(&listener);
        let mut query = query();
        query.url = url::Url::parse("https://probe.invalid/").unwrap();
        let (result, ()) = tokio::join!(request(&generation, "http", &query), server);
        check_certificate_error(result.unwrap_err());
    })
    .await
    .unwrap();
}

fn check_certificate_error(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("InvalidCertificate(UnknownIssuer)"),
        "{error}"
    );
}
