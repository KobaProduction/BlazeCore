use super::*;
use rustls::pki_types::CertificateDer;
const AUTHORIZATION: &str = "configured-token.account-thumbprint";
pub(super) async fn tls() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let source = setup();
        let count = Arc::new(AtomicUsize::new(0));
        let mut serving = serve_challenges(listener, source.clone(), true, count.clone());
        exercise(address, &source, &count).await;
        serving.shutdown().await;
    })
    .await
    .unwrap();
}
async fn exercise(address: SocketAddr, source: &Source, count: &AtomicUsize) {
    let normal = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let cert = normal.cert.der();
    let config = normal_config(cert);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config.clone()));
    before_publication(address, &connector, count).await;
    source.publish(
        Material::parse(
            &normal.cert.pem(),
            &normal.signing_key.serialize_pem(),
            &["proxy.test".into()],
        )
        .unwrap(),
    );
    after_publication(address, &connector, count, cert).await;
    reject_unknown(address).await;
    mixed(address, config, count, cert).await;
    check_expired_challenge(source, cert);
}
fn setup() -> Arc<Source> {
    let config = AcmeConfig {
        domains: vec!["proxy.test".into()],
        directory_url: "http://127.0.0.1:9/directory".into(),
        state_dir: "unused".into(),
        terms_of_service: None,
        contacts: vec![],
        challenge: ChallengeConfig::TlsAlpn01,
        ca_cert: None,
    };
    let source = Source::new("selection".into(), super::super::super::Spec::Acme(config)).unwrap();
    install(&source, AUTHORIZATION);
    source
}
fn install(source: &Source, authorization: &str) {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, authorization.as_bytes());
    source.challenges.write().push(challenge::Pending {
        domain: "proxy.test".into(),
        token: "configured-token".into(),
        authorization: authorization.into(),
        expires: Instant::now() + Duration::from_secs(60),
        tls: Some(
            challenge::tls_config("proxy.test", digest.as_ref(), Arc::new(DefaultTimeProvider))
                .unwrap(),
        ),
    });
}
fn normal_config(cert: &CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut normal_client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    normal_client.alpn_protocols = vec![b"normal".to_vec()];
    normal_client
}
async fn before_publication(
    address: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
    count: &AtomicUsize,
) {
    assert!(
        connector
            .connect(
                "proxy.test".try_into().unwrap(),
                TcpStream::connect(address).await.unwrap()
            )
            .await
            .is_err()
    );
    validate_tls_challenge(address, AUTHORIZATION).await;
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
async fn after_publication(
    address: SocketAddr,
    connector: &tokio_rustls::TlsConnector,
    count: &AtomicUsize,
    cert: &CertificateDer<'_>,
) {
    let mut connection = connector
        .connect(
            "proxy.test".try_into().unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        connection.get_ref().1.peer_certificates().unwrap()[0],
        *cert
    );
    let _ = connection.read(&mut [0]).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    validate_tls_challenge(address, AUTHORIZATION).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
}
async fn reject_unknown(address: SocketAddr) {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, AUTHORIZATION.as_bytes());
    for (sni, enable_sni, alpn) in [
        ("other.test", true, vec![b"acme-tls/1".to_vec()]),
        ("proxy.test", false, vec![b"acme-tls/1".to_vec()]),
    ] {
        let mut config = challenge_client(digest.as_ref());
        config.alpn_protocols = alpn;
        config.enable_sni = enable_sni;
        assert!(
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(
                    sni.to_owned().try_into().unwrap(),
                    TcpStream::connect(address).await.unwrap()
                )
                .await
                .is_err()
        );
    }
}
fn challenge_client(digest: &[u8]) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(ChallengeVerifier(digest.to_vec())))
    .with_no_client_auth()
}
async fn mixed(
    address: SocketAddr,
    mut normal_client: rustls::ClientConfig,
    count: &AtomicUsize,
    cert: &CertificateDer<'_>,
) {
    normal_client.alpn_protocols = vec![b"acme-tls/1".to_vec(), b"normal".to_vec()];
    let mut mixed = tokio_rustls::TlsConnector::from(Arc::new(normal_client))
        .connect(
            "proxy.test".try_into().unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mixed.get_ref().1.peer_certificates().unwrap()[0], *cert);
    assert_eq!(
        mixed.get_ref().1.alpn_protocol(),
        Some(b"normal".as_slice())
    );
    let _ = mixed.read(&mut [0]).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

fn check_expired_challenge(source: &Source, cert: &CertificateDer<'static>) {
    source.challenges.write()[0].expires = Instant::now();
    assert!(source.challenge_config(Some("proxy.test")).is_none());
    assert_eq!(source.current().unwrap().cert[0], *cert);
}
