use super::*;
use crate::async_stream::test_streams::FlushGatedStream;
use crate::reality::RealityClientConfig;
use crate::vless::vless_server_handler::{VlessSecurity, VlessTcpServerHandler};
const USER_ID: &str = "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4";
fn client(private_key: [u8; 32]) -> TlsConnection {
    use aws_lc_rs::agreement;
    let public_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_key)
        .unwrap()
        .compute_public_key()
        .unwrap();
    RealityClientConfig {
        fingerprint: None,
        mldsa65_verify: None,
        public_key: public_key.as_ref().try_into().unwrap(),
        short_id: [0; 8],
        server_name: "localhost".try_into().unwrap(),
        cipher_suites: Vec::new(),
    }
    .create_connection()
    .unwrap()
}
fn decoy() -> TlsConnection {
    let cert = rcgen::generate_simple_self_signed(
        (0..100)
            .map(|index| format!("host-{index}.example.test"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let decoy_config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();

    TlsConnection::new(rustls::ServerConnection::new(Arc::new(decoy_config)).unwrap())
}
fn oversized_config(private_key: [u8; 32]) -> RealityServerConfig {
    RealityServerConfig {
        mldsa65_key: None,
        private_key,
        short_ids: vec![[0; 8]],
        dest: NetLocation::from_str("localhost:443", None).unwrap(),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: Vec::new(),
    }
}
pub(super) async fn oversized() {
    let private_key = [1; 32];
    let mut client = client(private_key);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut decoy = decoy();
    decoy.feed(&hello).unwrap();
    let mut response = Vec::new();
    decoy.write_tls(&mut response).unwrap();
    let target = forwarding_target(oversized_config(private_key), &listener);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    // A ClientHello split across records authenticates like a single-record one, while
    // dest still receives the client's records unchanged.
    for wire_hello in [hello.clone(), crate::sniff::tests::records(&hello, 100)] {
        attempt(&target, &listener, &resolver, wire_hello, &response).await;
    }
}
async fn attempt(
    target: &RealityServerTarget,
    listener: &TcpListener,
    resolver: &Arc<dyn Resolver>,
    wire_hello: Vec<u8>,
    response: &[u8],
) {
    let (io, parsed, _peer) = oversized_input(&wire_hello).await;
    let decoy_io = reply_and_close(listener, &wire_hello, response);
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            setup_reality_server_stream(io, target, parsed, resolver),
            decoy_io,
        )
    })
    .await
    .unwrap();
    let error = result.err().expect("invalid encrypted records must fail");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
}
async fn oversized_input(wire_hello: &[u8]) -> (Stream, ParsedClientHello, DuplexStream) {
    let (io, mut peer) = tokio::io::duplex(65540);
    let mut flight = wire_hello.to_vec();
    flight.extend_from_slice(&[0x17, 0x03, 0x03, 0, 1, 0].repeat(6000));
    peer.write_all(&flight).await.unwrap();
    let mut io: Box<dyn AsyncStream> = Box::new(io);
    let parsed = crate::shadow_tls::read_client_hello(&mut io).await.unwrap();
    assert!(parsed.client_reader.unparsed_data().len() > 33290);
    (io, parsed, peer)
}
fn vless(
    selector: Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> InnerProtocol {
    InnerProtocol::Normal(Box::new(
        VlessTcpServerHandler::new(
            USER_ID,
            false,
            (selector, resolver.clone()),
            None,
            VlessSecurity {
                encryption: None,
                vision: false,
            },
            resources,
        )
        .unwrap(),
    ))
}
fn vless_target(
    sc: RealityServerConfig,
    listener: &TcpListener,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> RealityServerTarget {
    let dest = NetLocation::new(
        crate::address::Address::Hostname("localhost".into()),
        listener.local_addr().unwrap().port(),
    );
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    RealityServerTarget {
        mldsa65_key: None,
        private_key: sc.private_key,
        short_ids: sc.short_ids,
        dest,
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: sc.cipher_suites,
        effective_selector: selector.clone(),
        inner_protocol: vless(selector, resolver, resources),
        dest_client_chain: direct(resources),
    }
}
async fn serve(io: DuplexStream, target: RealityServerTarget, resolver: Arc<dyn Resolver>) {
    let mut io: Box<dyn AsyncStream> = Box::new(FlushGatedStream::new(io));
    let parsed = crate::shadow_tls::read_client_hello(&mut io).await.unwrap();
    let setup = setup_reality_server_stream(io, &target, parsed, &resolver)
        .await
        .unwrap();
    flush(setup).await;
}
async fn flush(setup: TcpServerSetupResult) {
    let TcpServerSetupResult::TcpForward {
        mut stream,
        need_initial_flush,
        connection_success_response,
        ..
    } = setup
    else {
        panic!("expected TCP forwarding");
    };
    assert!(need_initial_flush, "REALITY must flush the inner handoff");
    stream
        .write_all(&connection_success_response.unwrap())
        .await
        .unwrap();
    if need_initial_flush {
        stream.flush().await.unwrap();
    }
}
async fn request(mut peer: DuplexStream, client: TlsConnection, hello: &[u8]) {
    peer.write_all(hello).await.unwrap();
    let mut stream = CryptoTlsStream::handshake(peer, client, TlsReadMode::Stream, &[])
        .await
        .unwrap();
    let mut request = vec![0];
    request.extend_from_slice(&crate::uuid_util::parse_uuid(USER_ID).unwrap());
    request.extend_from_slice(&[0, 1, 0, 80, 1, 127, 0, 0, 1]);
    stream.write_all(&request).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = [0; 2];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [0, 0]);
}

async fn reply_and_close(listener: &TcpListener, hello: &[u8], response: &[u8]) {
    drop(reply(listener, hello, response).await);
}

pub(super) async fn handoff() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (cc, sc) = configs(CipherSuite::AES_128_GCM_SHA256);
    let mut client = cc.create_connection().unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let response = crate::reality::default_target_records(&hello[44..76]).concat();
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target = vless_target(sc, &listener, &resolver, &resources);
    let (io, peer) = tokio::io::duplex(64);
    let server = serve(io, target, resolver);
    let decoy = reply_and_close(&listener, &hello, &response);
    let peer = request(peer, client, &hello);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, decoy, peer);
    })
    .await
    .unwrap();
}
