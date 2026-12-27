use super::*;
fn thumbprint(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    B64.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        canonical.as_bytes(),
    ))
}
pub(super) async fn validate_challenge(state: &Arc<Mutex<CaState>>, id: usize) -> io::Result<()> {
    let (address, kind, token, authorization) = {
        let state = state.lock();
        let token = state.orders[id].token.clone();
        (
            state.challenge_address,
            state.kind,
            token.clone(),
            format!("{token}.{}", thumbprint(state.jwk.as_ref().unwrap())),
        )
    };
    if kind == "http-01" {
        validate_http(address, &token, &authorization).await?;
    } else {
        validate_tls_challenge(address, &authorization).await;
    }
    state.lock().orders[id].status = "ready";
    state.lock().orders[id].challenge_status = "valid";
    Ok(())
}
async fn validate_http(address: SocketAddr, token: &str, authorization: &str) -> io::Result<()> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(
            format!("GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut bytes = Vec::new();
    stream.take(8192).read_to_end(&mut bytes).await?;
    let bytes = String::from_utf8(bytes).unwrap();
    assert!(bytes.starts_with("HTTP/1.1 200 "));
    assert_eq!(bytes.split_once("\r\n\r\n").unwrap().1, authorization);
    Ok(())
}
#[derive(Debug)]
pub(super) struct ChallengeVerifier(pub(super) Vec<u8>);

impl rustls::client::danger::ServerCertVerifier for ChallengeVerifier {
    fn verify_server_cert(
        &self,
        end: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        assert!(intermediates.is_empty());
        assert_eq!(name.to_str(), "proxy.test");
        let (_, parsed) = x509_parser::parse_x509_certificate(end).unwrap();
        parsed.verify_signature(None).unwrap();
        assert!(parsed.validity().is_valid());
        assert!(parsed.validity().not_after.timestamp() <= now() + 600);
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        assert_eq!(
            san.value.general_names,
            [x509_parser::extensions::GeneralName::DNSName("proxy.test")]
        );
        let extension = parsed
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .unwrap();
        assert!(extension.critical);
        assert_eq!(&extension.value[..2], &[4, 32]);
        assert_eq!(&extension.value[2..], self.0);
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_tls13_signature(message, cert, signature)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let (_, cert) = x509_parser::parse_x509_certificate(cert).unwrap();
        assert_eq!(
            signature.scheme,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256
        );
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            cert.public_key().subject_public_key.data.as_ref(),
        )
        .verify(message, signature.signature())
        .unwrap();
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
pub(super) async fn validate_tls_challenge(address: SocketAddr, authorization: &str) {
    let connector = connector(authorization);
    let mut stream = connector
        .connect(
            "proxy.test".try_into().unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"acme-tls/1".as_slice())
    );
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
}
fn connector(authorization: &str) -> tokio_rustls::TlsConnector {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, authorization.as_bytes());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(ChallengeVerifier(digest.as_ref().to_vec())))
    .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config))
}
#[derive(Debug)]
struct CountProxy(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl crate::tcp::tcp_handler::TcpServerHandler for CountProxy {
    async fn setup_server_stream(
        &self,
        _: Box<dyn crate::async_stream::AsyncStream>,
    ) -> io::Result<crate::tcp::tcp_handler::TcpServerSetupResult> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("test proxy reached"))
    }
}

fn tls_handler(
    source: Arc<Source>,
    count: Arc<AtomicUsize>,
) -> crate::tls_server_handler::TlsServerHandler {
    let config = server_config(&source);
    let target = crate::tls_server_handler::TlsServerTarget::Tls {
        certificate_source: Some(source),
        server_config: Arc::new(config),
        effective_selector: Arc::new(crate::client_proxy_selector::ClientProxySelector::new(
            vec![],
        )),
        inner_protocol: crate::tls_server_handler::InnerProtocol::Normal(Box::new(CountProxy(
            count,
        ))),
    };
    crate::tls_server_handler::TlsServerHandler::new(
        [("proxy.test".to_owned(), target)].into_iter().collect(),
        None,
        None,
        Arc::new(crate::resolver::NativeResolver::new()),
    )
}
fn server_config(source: &Arc<Source>) -> rustls::ServerConfig {
    crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity {
            cert_bytes: &[],
            key_bytes: &[],
            source: Some(source),
        },
        crate::rustls_config_util::ServerTlsSettings {
            ca_cert_bytes: vec![],
            alpn_protocols: &["normal".into()],
            client_fingerprints: &[],
            key_exchange_groups: &Default::default(),
        },
    )
    .unwrap()
}
pub(super) fn serve_challenges(
    listener: TcpListener,
    source: Arc<Source>,
    tls_alpn: bool,
    count: Arc<AtomicUsize>,
) -> JoinSet<()> {
    let mut serving = JoinSet::new();
    if tls_alpn {
        serving.spawn(serve_tls(listener, source, count));
    } else {
        serving.spawn(async move {
            challenge::serve(vec![Arc::new(listener)], source)
                .await
                .unwrap();
        });
    }
    serving
}
async fn serve_tls(listener: TcpListener, source: Arc<Source>, count: Arc<AtomicUsize>) {
    use crate::tcp::tcp_handler::TcpServerHandler;
    let handler = Arc::new(tls_handler(source.clone(), count.clone()));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _accepted = listener.accept() => {
                let (stream, _) = _accepted.unwrap();
                let handler = handler.clone();
                connections.spawn(async move { handler.setup_server_stream(Box::new(stream)).await });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}
