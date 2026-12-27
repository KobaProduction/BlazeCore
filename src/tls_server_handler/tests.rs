use super::*;
use crate::port_forward_handler::PortForwardServerHandler;

fn server_config(cert: &rcgen::CertifiedKey<rcgen::KeyPair>) -> rustls::ServerConfig {
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap()
}

#[test]
fn large_client_hellos_split_into_tiny_records_reach_rustls() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut padding = vec![0xff, 0xa5, 0x10, 0x00];
    padding.resize(4 + 0x1000, 0);
    let hello = crate::sniff::tests::extend_hello(
        crate::sniff::tests::hello(&rustls::version::TLS13, true),
        &padding,
    );
    let records = crate::sniff::tests::records(&hello, 1);
    let mut connection = rustls::ServerConnection::new(Arc::new(server_config(&cert))).unwrap();
    feed_rustls_server_connection(&mut connection, &records).unwrap();
    connection.process_new_packets().unwrap();
    assert!(
        connection.wants_write(),
        "rustls must answer the reassembled ClientHello"
    );
}

use crate::client_proxy_chain::{ClientProxyChain, InitialHopEntry};
use crate::tcp::socket_connector_impl::SocketConnectorImpl;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn acme_offers_preserve_reality_forwarding_and_case_sensitive_routing() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for uppercase in [false, true] {
            check_forwarding(uppercase).await;
        }
    })
    .await
    .unwrap();
}
async fn check_forwarding(uppercase: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = NetLocation::from_ip_addr(
        listener.local_addr().unwrap().ip(),
        listener.local_addr().unwrap().port(),
    );
    let handler = forwarding_handler(dest, uppercase);
    let hello = client_hello(uppercase);
    let (server, mut peer) = tokio::io::duplex(65536);
    peer.write_all(&hello).await.unwrap();
    let decoy = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = vec![0; hello.len()];
        socket.read_exact(&mut received).await.unwrap();
        assert_eq!(received, hello);
    };
    let (result, ()) = tokio::join!(handler.setup_server_stream(Box::new(server)), decoy);
    assert!(matches!(result.unwrap(), TcpServerSetupResult::Session(_)));
}
fn direct() -> ClientProxyChain {
    ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(
            SocketConnectorImpl::from_config(
                &crate::config::ResolvedClientConfig::default(),
                None,
                &crate::resources::test_support::new_scope(Default::default()),
            )
            .unwrap(),
        ))],
        Vec::new(),
    )
}
fn reality(dest: NetLocation, selector: Arc<ClientProxySelector>) -> TlsServerTarget {
    TlsServerTarget::Reality(RealityServerTarget {
        mldsa65_key: None,
        private_key: [1; 32],
        short_ids: vec![[0; 8]],
        dest: dest.clone(),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: Vec::new(),
        effective_selector: selector.clone(),
        inner_protocol: InnerProtocol::Normal(Box::new(PortForwardServerHandler::new(
            vec![dest.clone()],
            selector.clone(),
        ))),
        dest_client_chain: direct(),
    })
}
fn forwarding_handler(dest: NetLocation, uppercase: bool) -> TlsServerHandler {
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let reality = reality(dest.clone(), selector.clone());
    let mut targets = FxHashMap::default();
    let default = if uppercase {
        targets.insert("proxy.test".into(), proxy_target(dest, selector));
        Some(reality)
    } else {
        targets.insert("proxy.test".into(), reality);
        None
    };
    TlsServerHandler::new(
        targets,
        default,
        None,
        Arc::new(crate::resolver::NativeResolver::new()),
    )
}
fn proxy_target(dest: NetLocation, selector: Arc<ClientProxySelector>) -> TlsServerTarget {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    TlsServerTarget::Tls {
        certificate_source: None,
        server_config: Arc::new(server_config(&cert)),
        effective_selector: selector.clone(),
        inner_protocol: InnerProtocol::Normal(Box::new(PortForwardServerHandler::new(
            vec![dest],
            selector,
        ))),
    }
}
fn client_hello(uppercase: bool) -> Vec<u8> {
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    if !uppercase {
        config.alpn_protocols.push(b"h2".to_vec());
    }
    let name = if uppercase {
        "PROXY.TEST"
    } else {
        "proxy.test"
    };
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), name.try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    hello
}
fn split_handler(server_config: rustls::ServerConfig) -> TlsServerHandler {
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let target = TlsServerTarget::Tls {
        certificate_source: None,
        server_config: Arc::new(server_config),
        effective_selector: selector.clone(),
        inner_protocol: InnerProtocol::Normal(Box::new(PortForwardServerHandler::new(
            vec![NetLocation::new(
                crate::address::Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                9,
            )],
            selector,
        ))),
    };
    TlsServerHandler::new(
        FxHashMap::default(),
        Some(target),
        None,
        Arc::new(crate::resolver::NativeResolver::new()),
    )
}
#[tokio::test]
async fn client_hellos_split_across_records_complete_the_handshake() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_config = server_config(&cert);
    let handler = split_handler(server_config);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The smallest fragment rustls allows splits the ClientHello across many records.
    client_config.max_fragment_size = Some(32);
    complete_handshake(handler, client_config).await;
}
async fn complete_handshake(handler: TlsServerHandler, client_config: rustls::ClientConfig) {
    let (server_io, client_io) = tokio::io::duplex(65536);
    let client = async {
        tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect("localhost".try_into().unwrap(), client_io)
            .await
    };
    let (setup, client) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(handler.setup_server_stream(Box::new(server_io)), client)
    })
    .await
    .unwrap();
    setup.unwrap();
    client.unwrap();
}
