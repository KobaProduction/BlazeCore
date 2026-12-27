use super::*;
type Verifier = Arc<rustls::client::WebPkiServerVerifier>;

#[tokio::test]
async fn quic_hostname_verification_survives_explicit_null_sni() {
    let case = Verification {
        host: "localhost",
        certificate_name: "localhost",
        sni: NoneOrOne::None,
        ipv6: false,
        succeeds: true,
    };
    case.check(&QUIC_PROTOCOLS[..2]).await;
}
const QUIC_PROTOCOLS: &[&str] = &[
    r#"{"type":"socks"}"#,
    r#"{"type":"xhttp","http_version":"h3","protocol":{"type":"socks"}}"#,
    r#"{"type":"xhttp","http_version":"h3","quic_params":{"disableChromeParrot":true},"protocol":{"type":"socks"}}"#,
    r#"{"type":"hysteria2","password":"password"}"#,
    r#"{"type":"tuic","uuid":"01234567-89ab-4def-8123-456789abcdef","password":"password"}"#,
];

#[tokio::test]
async fn quic_verifies_ip_certificates_without_sni() {
    for (host, ipv6) in [("127.0.0.1", false), ("::1", true)] {
        for sni in [NoneOrOne::Unspecified, NoneOrOne::None] {
            Verification {
                host,
                certificate_name: host,
                sni,
                ipv6,
                succeeds: true,
            }
            .check(QUIC_PROTOCOLS)
            .await;
        }
    }
}

type NameCase = (
    &'static str,
    &'static str,
    NoneOrOne<&'static str>,
    bool,
    bool,
);
fn name_cases() -> [NameCase; 9] {
    use NoneOrOne::{One, Unspecified};

    [
        ("localhost", "localhost", Unspecified, false, true),
        ("localhost", "localhost", NoneOrOne::None, true, true),
        ("127.0.0.1", "localhost", One("localhost"), false, true),
        ("::1", "localhost", One("localhost"), true, true),
        ("127.0.0.1", "localhost", Unspecified, false, false),
        ("::1", "localhost", NoneOrOne::None, true, false),
        ("127.0.0.1", "example.com", NoneOrOne::None, false, false),
        ("::1", "example.com", Unspecified, true, false),
        ("localhost", "localhost", One("wrong.example"), true, false),
    ]
}
#[tokio::test]
async fn quic_verifies_hostnames_and_sni_overrides() {
    for (host, certificate_name, sni, ipv6, succeeds) in name_cases() {
        Verification {
            host,
            certificate_name,
            sni,
            ipv6,
            succeeds,
        }
        .check(QUIC_PROTOCOLS)
        .await;
    }
}

struct Verification<'a> {
    host: &'a str,
    certificate_name: &'a str,
    sni: NoneOrOne<&'a str>,
    ipv6: bool,
    succeeds: bool,
}
fn tls(certificate_name: &str) -> (rustls::ServerConfig, rustls::RootCertStore) {
    let certificate = rcgen::generate_simple_self_signed(vec![certificate_name.into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    (server_tls, roots)
}
fn server(certificate_name: &str, ipv6: bool) -> (quinn::Endpoint, Verifier) {
    let (server_tls, roots) = tls(certificate_name);
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        )),
        if ipv6 { "[::]:0" } else { "0.0.0.0:0" }.parse().unwrap(),
    )
    .unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    (server, verifier)
}
impl Verification<'_> {
    fn config(&self, protocol: &str, port: u16) -> ResolvedClientConfig {
        let host = self.host;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let mut quic = serde_json::json!({"verify":true,"alpn_protocols":["h3"]});
        match self.sni {
            NoneOrOne::Unspecified => {}
            NoneOrOne::None => quic["sni_hostname"] = serde_json::Value::Null,
            NoneOrOne::One(name) => quic["sni_hostname"] = name.into(),
        }

        crate::config::test_support::from_json(serde_json::json!({
            "address":format!("{host}:{port}"),"transport":"quic","quic_settings":quic,
            "protocol":serde_json::from_str::<serde_json::Value>(protocol).unwrap()
        }))
        .unwrap()
    }
    async fn check(&self, protocols: &[&str]) {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let (server, verifier) = server(self.certificate_name, self.ipv6);
        let port = server.local_addr().unwrap().port();
        let peer_address = format!("{}:{port}", if self.ipv6 { "[::1]" } else { "127.0.0.1" });
        let resolver: Arc<dyn Resolver> =
            Arc::new(FixedResolver(vec![peer_address.parse().unwrap()]));
        for protocol in protocols {
            let config = self.config(protocol, port);
            let connector = self.connector(&config, &resources, &verifier);
            let attempt = self.attempt(connector, &resolver, &server, config);
            tokio::time::timeout(Duration::from_secs(3), attempt)
                .await
                .unwrap();
        }
        server.close(0u32.into(), b"done");
    }
    fn expected_sni<'a>(&'a self, config: &'a ResolvedClientConfig) -> Option<&'a str> {
        match self.sni {
            NoneOrOne::Unspecified => config.address.address().hostname(),
            NoneOrOne::None => None,
            NoneOrOne::One(name) => Some(name),
        }
    }
    fn connector(
        &self,
        config: &ResolvedClientConfig,
        resources: &Arc<ResourceScope>,
        verifier: &Verifier,
    ) -> SocketConnectorImpl {
        let mut connector =
            SocketConnectorImpl::from_config(config, Some(&config.address), resources).unwrap();
        let TransportConfig::Quic {
            endpoints,
            sni_hostname,
            ..
        } = &mut connector.transport
        else {
            unreachable!()
        };
        assert_eq!(sni_hostname.as_deref(), self.expected_sni(config));
        install_test_quic_trust(endpoints, sni_hostname.is_some(), verifier);
        connector
    }
    async fn attempt(
        &self,
        connector: SocketConnectorImpl,
        resolver: &Arc<dyn Resolver>,
        server: &quinn::Endpoint,
        config: ResolvedClientConfig,
    ) {
        let target = ResolvedLocation::new(config.address.clone());
        let (client, peer) = tokio::join!(connector.connect_quic(resolver, &target), async {
            server.accept().await.unwrap().await
        },);
        if !self.succeeds {
            let error = match client {
                Err(error) => error,
                Ok(_) => panic!("certificate name mismatch unexpectedly succeeded"),
            };
            assert!(error.to_string().contains("not valid for name"), "{error}");
            assert!(peer.is_err());
            return;
        }
        let client = client.unwrap();
        let peer = peer.unwrap();
        assert_sni(&peer, self.expected_sni(&config));
        client.connection.close(0u32.into(), b"done");
    }
}
fn assert_sni(peer: &quinn::Connection, expected_sni: Option<&str>) {
    let handshake = peer
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(handshake.server_name.as_deref(), expected_sni);
}
fn trusted_config(
    endpoints: &QuicEndpoints,
    send_sni: bool,
    verifier: &Verifier,
) -> quinn::ClientConfig {
    let mut tls = try_create_client_config(crate::rustls_config_util::ClientTlsSettings {
        verify_webpki: true,
        server_fingerprints: vec![],
        alpn_protocols: vec!["h3".into()],
        enable_sni: send_sni,
        client_key_and_cert: None,
        tls13_only: false,
        key_exchange_groups: &Default::default(),
    })
    .unwrap();
    if matches!(endpoints, QuicEndpoints::ChromeInitial(_)) {
        quic_profile::configure_tls(&mut tls);
    }
    // Trust the local test certificate and keep hostname verification.
    tls.dangerous().set_certificate_verifier(verifier.clone());
    quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ))
}
fn install_test_quic_trust(
    endpoints: &mut QuicEndpoints,
    send_sni: bool,
    verifier: &Arc<rustls::client::WebPkiServerVerifier>,
) {
    let mut config = trusted_config(endpoints, send_sni, verifier);
    match endpoints {
        QuicEndpoints::Shared { endpoints, .. } => endpoints.set_config(config),
        QuicEndpoints::ChromeInitial(endpoint) => {
            let mut transport = quinn::TransportConfig::default();
            quic_profile::configure_transport(&mut transport, GlobalLimits::default());
            config.transport_config(Arc::new(transport));
            quic_profile::configure_client(&mut config);
            endpoint.config = config;
        }
        QuicEndpoints::Hopping(_) => unreachable!("test fixture does not configure hopping"),
    }
}

#[tokio::test]
async fn shared_quic_replaces_sockets_on_network_change_and_preserves_old_handles() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    resources.network_revision().monitor_started();
    let config = local_config();
    let connector =
        SocketConnectorImpl::from_config(&config, Some(&config.address), &resources).unwrap();
    let TransportConfig::Quic { endpoints, .. } = connector.transport else {
        unreachable!();
    };
    let peer = "127.0.0.1:443".parse().unwrap();
    let open = || endpoints.open(peer, None).unwrap();
    let before = open();
    let local = before.local_addr().unwrap();
    assert!(Arc::ptr_eq(&before, &open()));
    resources.network_revision().advance();
    let after = open();
    assert!(!Arc::ptr_eq(&before, &after));
    assert!(Arc::ptr_eq(&after, &open()));
    assert_eq!(before.local_addr().unwrap(), local);
    assert_ne!(after.local_addr().unwrap(), local);
}

pub(super) fn local_config() -> ResolvedClientConfig {
    crate::config::test_support::from_json(serde_json::json!({
    "address":"localhost:443","transport":"quic","quic_settings":{"verify":false},
    "protocol":{"type":"socks"}
    }))
    .unwrap()
}
async fn receive(server: &quinn::Endpoint) -> quinn::Connection {
    let connection = server.accept().await.unwrap().await.unwrap();
    let (_send, mut recv) = connection.accept_bi().await.unwrap();
    let mut data = [0; 4];
    recv.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ping");
    connection
}
async fn send(
    connector: &SocketConnectorImpl,
    resolver: &Arc<dyn Resolver>,
    config: &ResolvedClientConfig,
) -> Box<dyn AsyncStream> {
    use tokio::io::AsyncWriteExt;
    let mut stream = connector
        .connect(resolver, &ResolvedLocation::new(config.address.clone()))
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    stream
}
async fn ping(server: quinn::Endpoint, stalled: SocketAddr, resources: &Arc<ResourceScope>) {
    let server_addr = server.local_addr().unwrap();
    let addresses = if server_addr.is_ipv4() {
        vec![stalled, server_addr]
    } else {
        vec![server_addr]
    };
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(addresses));
    let config = local_config();
    let connector =
        SocketConnectorImpl::from_config(&config, Some(&config.address), resources).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        let (client, received) =
            tokio::join!(send(&connector, &resolver, &config), receive(&server));
        drop((client, received));
    })
    .await
    .unwrap();
    server.close(0u32.into(), b"done");
}
fn server_config() -> quinn::ServerConfig {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    quinn::ServerConfig::with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap()
}
#[tokio::test]
async fn hostname_quic_prefers_ipv4_without_waiting_for_stalled_ipv6() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let Ok(blackhole) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let stalled = blackhole.local_addr().unwrap();
    let server_config = server_config();
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let server = quinn::Endpoint::server(server_config.clone(), bind.parse().unwrap()).unwrap();
        ping(server, stalled, &resources).await;
    }
}
