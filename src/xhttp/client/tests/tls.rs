use super::*;
use crate::{
    clock::RuntimeClock, rustls_config_util::ClientTls, socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount,
};
use rustls::NamedGroup;
#[derive(Clone, Copy)]
enum Verification {
    Verified,
    Pinned,
}
fn protocol(xhttp: bool, verification: Verification, fingerprint: &str) -> serde_json::Value {
    let verify = matches!(verification, Verification::Verified);
    let mut protocol = json!({
        "type": "tls",
        "sni_hostname": null,
        "verify": verify,
        "server_fingerprints": [fingerprint],
        "protocol": {"type": "noop"}
    });
    if xhttp {
        protocol["protocol"] = json!({
            "type": "xhttp", "http_version": "h2", "mode": "stream-one",
            "protocol": {"type": "socks"}
        });
    } else {
        protocol["alpn_protocols"] = json!(["http/1.1"]);
    }
    protocol
}
#[derive(Debug)]
enum OutboundTlsTestCarrier {
    Ordinary(crate::tcp::proxy_connector_impl::ProxyConnectorImpl),
    Xhttp(Arc<Client>),
}

impl OutboundTlsTestCarrier {
    fn build(
        xhttp: bool,
        endpoint: &str,
        verification: Verification,
        fingerprint: &str,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        let protocol = protocol(xhttp, verification, fingerprint);
        let config = crate::config::test_support::from_json(json!({
            "address": endpoint,
            "protocol": protocol
        }))
        .unwrap();
        let resolver = Arc::new(crate::resolver::NativeResolver::new());
        if xhttp {
            crate::xhttp::connector::build_for_workers(&config, resolver, factory)
                .map(|carrier| Self::Xhttp(carrier.expect("XHTTP transport").0))
        } else {
            crate::tcp::proxy_connector_impl::ProxyConnectorImpl::from_config_for_workers(
                config, resolver, factory,
            )
            .map(|carrier| Self::Ordinary(carrier.expect("ordinary TLS transport")))
        }
    }

    async fn open(
        &self,
        stream: tokio::io::DuplexStream,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        use crate::tcp::proxy_connector::ProxyConnector;
        match self {
            Self::Ordinary(connector) => {
                let target = NetLocation::from_str("target.test:80", None)
                    .unwrap()
                    .into();
                connector
                    .setup_tcp_stream(Box::new(stream), &target)
                    .await
                    .map(|setup| setup.client_stream)
            }
            Self::Xhttp(client) => {
                let dialer = one_shot(stream);
                assert_eq!(client.version, XhttpVersion::H2);
                client.open_tcp(&dialer, None, client.version).await
            }
        }
    }
}
fn one_shot(stream: tokio::io::DuplexStream) -> Arc<dyn CarrierDialer> {
    Arc::new(OneShotTlsCarrier {
        route: RouteKey(vec![]),
        stream: parking_lot::Mutex::new(Some(stream)),
    })
}
#[derive(Debug)]
struct OneShotTlsCarrier {
    route: RouteKey,
    stream: parking_lot::Mutex<Option<tokio::io::DuplexStream>>,
}

#[async_trait::async_trait]
impl CarrierDialer for OneShotTlsCarrier {
    fn route_key(&self) -> &RouteKey {
        &self.route
    }

    async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        Ok(Box::new(
            self.stream.lock().take().expect("single TLS dial"),
        ))
    }
}
type Roots = Arc<rustls::RootCertStore>;
type Case<'a> = (&'a str, &'a Roots, &'a str, Option<&'a str>);
fn unrelated() -> rustls::pki_types::CertificateDer<'static> {
    let mut unrelated = rcgen::CertificateParams::new(vec!["unrelated.test".into()]).unwrap();
    unrelated
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Unrelated runtime root");
    let unrelated = unrelated
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    unrelated.der().clone()
}
fn roots(cert: &rustls::pki_types::CertificateDer<'_>) -> Roots {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    Arc::new(roots)
}
fn digest(cert: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert);
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn acceptor(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: Vec<u8>,
) -> tokio_rustls::TlsAcceptor {
    let mut server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(server))
}
fn cases<'a>(
    trusted: &'a Roots,
    untrusted: &'a Roots,
    pin: &'a str,
    wrong_pin: &'a str,
) -> [Case<'a>; 4] {
    [
        ("peer.test:443", trusted, pin, None),
        ("peer.test:443", untrusted, pin, Some("UnknownIssuer")),
        (
            "peer.test:443",
            trusted,
            wrong_pin,
            Some("unknown server fingerprint"),
        ),
        ("wrong.test:443", trusted, pin, Some("NotValidForName")),
    ]
}
pub(super) async fn trust() {
    let certificate = rcgen::generate_simple_self_signed(vec!["peer.test".into()]).unwrap();
    let trusted = roots(certificate.cert.der());
    let untrusted = roots(&unrelated());
    let pin = digest(certificate.cert.der().as_ref());
    let wrong_pin = "00".repeat(32);
    assert_ne!(pin, wrong_pin);
    let acceptor = acceptor(
        certificate.cert.der().clone(),
        certificate.signing_key.serialize_der(),
    );
    let cases = cases(&trusted, &untrusted, &pin, &wrong_pin);
    tokio::time::timeout(Duration::from_secs(5), handshakes(acceptor, cases))
        .await
        .expect("local outbound TLS handshake did not finish");
}
async fn handshakes(acceptor: tokio_rustls::TlsAcceptor, cases: [Case<'_>; 4]) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::new(RuntimeClock::default());
    for (xhttp, expected_alpn) in [(false, b"http/1.1".as_slice()), (true, b"h2")] {
        // Construct all trust contexts before opening a connection.
        let carriers = cases.map(|(endpoint, roots, pin, cause)| {
            let carrier = build(xhttp, endpoint, roots, pin, (&resources, &clock));
            (carrier, cause)
        });
        for (carrier, cause) in carriers {
            handshake(&acceptor, carrier, cause, xhttp, expected_alpn).await;
        }
    }
}
fn build(
    xhttp: bool,
    endpoint: &str,
    roots: &Roots,
    pin: &str,
    (resources, clock): (&Arc<crate::resources::ResourceScope>, &Arc<RuntimeClock>),
) -> OutboundTlsTestCarrier {
    let factory = ClientTransportFactory::with_client_tls(
        resources,
        WorkerCount::STANDALONE,
        ClientTls::new(clock, Some(roots)),
        &EgressSockets::Standalone,
    );

    OutboundTlsTestCarrier::build(xhttp, endpoint, Verification::Verified, pin, &factory).unwrap()
}
async fn handshake(
    acceptor: &tokio_rustls::TlsAcceptor,
    carrier: OutboundTlsTestCarrier,
    cause: Option<&str>,
    xhttp: bool,
    expected_alpn: &[u8],
) {
    let (client, peer) = tokio::io::duplex(16384);
    let (client, peer) = tokio::join!(carrier.open(client), acceptor.accept(peer));
    if let Some(cause) = cause {
        assert_failure(client.err(), xhttp, cause);
        assert!(peer.is_err());
    } else {
        let _client = client.unwrap_or_else(|error| panic!("xhttp={xhttp}: {error}"));
        let peer = peer.unwrap();
        let (_, tls) = peer.get_ref();
        assert_eq!(tls.server_name(), None, "xhttp={xhttp}");
        assert_eq!(tls.alpn_protocol(), Some(expected_alpn), "xhttp={xhttp}");
    }
}

fn assert_failure(error: Option<io::Error>, xhttp: bool, cause: &str) {
    let error = error.unwrap_or_else(|| panic!("xhttp={xhttp}: accepted despite {cause}"));
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "xhttp={xhttp}: {error}"
    );
    assert!(error.to_string().contains(cause), "xhttp={xhttp}: {error}");
}
pub(super) fn empty_roots() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::new(RuntimeClock::default());
    let roots = Arc::new(rustls::RootCertStore::empty());
    let factory = ClientTransportFactory::with_client_tls(
        &resources,
        WorkerCount::STANDALONE,
        ClientTls::new(&clock, Some(&roots)),
        &EgressSockets::Standalone,
    );
    let pin = "01".repeat(32);
    for xhttp in [false, true] {
        check_empty(&factory, xhttp, &pin);
    }
}
fn check_empty(factory: &ClientTransportFactory<'_>, xhttp: bool, pin: &str) {
    let error =
        OutboundTlsTestCarrier::build(xhttp, "peer.test:443", Verification::Verified, pin, factory)
            .expect_err("WebPKI needs a trust anchor");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "xhttp={xhttp}");
    OutboundTlsTestCarrier::build(xhttp, "peer.test:443", Verification::Pinned, pin, factory)
        .unwrap_or_else(|error| panic!("xhttp={xhttp}: pin-only setup failed: {error}"));
}

pub(super) fn key_exchange() {
    let resolver = Arc::new(crate::resolver::NativeResolver::new());
    for (groups, expected) in [
        (json!(["X25519"]), vec![NamedGroup::X25519]),
        (json!(["X25519MLKEM768"]), vec![NamedGroup::X25519MLKEM768]),
        (
            json!(["SecP256r1MLKEM768", "X25519"]),
            vec![NamedGroup::secp256r1MLKEM768, NamedGroup::X25519],
        ),
    ] {
        for (version, alpn) in [("h1", b"http/1.1".as_slice()), ("h2", b"h2")] {
            let client = with_groups(resolver.clone(), &groups, version);
            check_groups(&client, &expected, alpn);
        }
    }
}
fn with_groups(
    resolver: Arc<crate::resolver::NativeResolver>,
    groups: &serde_json::Value,
    version: &str,
) -> Arc<Client> {
    let config = crate::config::test_support::from_json(json!({
        "address":"localhost:443", "protocol":{
            "type":"tls", "verify":false, "key_exchange_groups":groups,
            "protocol":{"type":"xhttp", "http_version":version,
                "protocol":{"type":"socks"}}
        }
    }))
    .unwrap();
    let (client, _) = crate::xhttp::connector::build(
        &config,
        resolver.clone(),
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
    .unwrap();
    client
}
fn check_groups(client: &Client, expected: &[NamedGroup], alpn: &[u8]) {
    let Security::Tls { config, .. } = &client.security else {
        panic!("expected TLS carrier");
    };
    assert_eq!(
        config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(config.alpn_protocols, [alpn]);
}
