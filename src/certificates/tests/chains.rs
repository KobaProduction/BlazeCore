use super::*;
type Issuer = rcgen::CertifiedIssuer<'static, rcgen::KeyPair>;
type Pair = (rcgen::Certificate, rcgen::KeyPair);
pub(super) async fn p521() {
    tokio::time::timeout(Duration::from_secs(10), rotate())
        .await
        .unwrap();
}
fn issuer(key: rcgen::KeyPair) -> Issuer {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    rcgen::CertifiedIssuer::self_signed(params, key).unwrap()
}
fn issue(issuer: &Issuer) -> Pair {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["proxy.test".into()])
        .unwrap()
        .signed_by(&key, issuer)
        .unwrap();
    (cert, key)
}
async fn rotate() {
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap());
    let (first, first_key) = issue(&issuer);
    let chain = format!("{}{}", first.pem(), issuer.pem());
    check_verifier(&first, &issuer);
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");
    std::fs::write(&cert_path, &chain).unwrap();
    std::fs::write(&key_path, first_key.serialize_pem()).unwrap();
    for kind in ["inline", "legacy", "named-pem", "named-source"] {
        check_config(kind, &cert_path, &key_path, &chain, &first_key).await;
    }
    check_rotation(
        directory.path(),
        &issuer,
        [(first, first_key), issue(&issuer)],
    )
    .await;
}
fn check_verifier(first: &rcgen::Certificate, issuer: &Issuer) {
    // x509-parser's verifier does not cover this provider-supported algorithm.
    let (_, parsed) = x509_parser::parse_x509_certificate(first.der()).unwrap();
    let (_, root) = x509_parser::parse_x509_certificate(issuer.der()).unwrap();
    assert!(parsed.verify_signature(Some(root.public_key())).is_err());
}
async fn check_config(
    kind: &str,
    cert_path: &Path,
    key_path: &Path,
    chain: &str,
    first_key: &rcgen::KeyPair,
) {
    let mut configs = vec![];
    let mut target =
        serde_json::json!({"cert": cert_path, "key": key_path, "protocol": {"type": "socks"}});
    match kind {
        "inline" => {
            target["cert"] = serde_json::json!(chain);
            target["key"] = serde_json::json!(first_key.serialize_pem());
        }
        "named-pem" => named_pem(&mut configs, &mut target, cert_path, key_path),
        "named-source" => target = named_source(&mut configs, cert_path, key_path),
        _ => {}
    }
    configs.push(serde_json::json!({"address": "127.0.0.1:18443", "protocol": {"type": "tls", "default_tls_target": target}}));
    let configs = serde_json::from_value(serde_json::to_value(configs).unwrap()).unwrap();
    let (configs, _) = crate::config::convert_cert_paths(configs).await.unwrap();
    crate::config::create_server_configs(configs).unwrap();
}
fn named_pem(
    configs: &mut Vec<serde_json::Value>,
    target: &mut serde_json::Value,
    cert_path: &Path,
    key_path: &Path,
) {
    configs.push(serde_json::json!({"pem": "chain", "path": cert_path}));
    configs.push(serde_json::json!({"pem": "private", "path": key_path}));
    target["cert"] = serde_json::json!("chain");
    target["key"] = serde_json::json!("private");
}
fn named_source(
    configs: &mut Vec<serde_json::Value>,
    cert_path: &Path,
    key_path: &Path,
) -> serde_json::Value {
    configs.push(serde_json::json!({"certificate_source": "shared", "type": "files", "cert": cert_path, "key": key_path}));
    serde_json::json!({"certificate_source": "shared", "protocol": {"type": "socks"}})
}
async fn check_rotation(dir: &Path, issuer: &Issuer, pairs: [Pair; 2]) {
    let source = file_source(dir);
    let base = tls_base(&source, "test");
    let connector = trusted(issuer);
    for (cert, key) in pairs {
        std::fs::write(
            dir.join("cert.pem"),
            format!("{}{}", cert.pem(), issuer.pem()),
        )
        .unwrap();
        std::fs::write(dir.join("key.pem"), key.serialize_pem()).unwrap();
        source.refresh_files().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(source.snapshot(&base));
        check_handshake(acceptor, &connector, &cert).await;
    }
}
fn trusted(issuer: &Issuer) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"test".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(client))
}
async fn check_handshake(
    acceptor: tokio_rustls::TlsAcceptor,
    connector: &tokio_rustls::TlsConnector,
    cert: &rcgen::Certificate,
) {
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (client, server) = tokio::join!(
        connector.connect("proxy.test".try_into().unwrap(), client),
        acceptor.accept(server),
    );
    server.unwrap();
    assert_eq!(
        client.unwrap().get_ref().1.peer_certificates().unwrap()[0],
        *cert.der()
    );
}
pub(super) fn rsa() {
    let issuer = issuer(rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap());
    let (leaf, key) = issue(&issuer);
    let chain = format!("{}{}", leaf.pem(), issuer.pem());
    Material::parse(&chain, &key.serialize_pem(), &["proxy.test".into()]).unwrap();

    let reversed = format!("{}{}", issuer.pem(), leaf.pem());
    let error = Material::parse(&reversed, &key.serialize_pem(), &[])
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "invalid certificate chain signature or order"
    );
    check_missing(&chain, &key);
}
fn check_missing(chain: &str, key: &rcgen::KeyPair) {
    let error = Material::parse(
        chain,
        &key.serialize_pem(),
        &["proxy.test".into(), "missing.test".into()],
    )
    .err()
    .unwrap();
    assert_eq!(
        error.to_string(),
        "certificate does not cover every configured ACME domain"
    );
}
