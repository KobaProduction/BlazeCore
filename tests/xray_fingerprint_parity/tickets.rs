use super::*;

pub(super) async fn psk_vless_roundtrip(
    config: rustls::ClientConfig,
    server: SocketAddr,
    target: SocketAddr,
) -> io::Result<Option<rustls::HandshakeKind>> {
    const PAYLOAD: &[u8; 11] = b"resumed tls";
    let target_ip = ipv4_target(target)?;
    let socket = TcpStream::connect(server).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect("test.local".try_into().unwrap(), socket)
        .await?;
    let request = psk_request(target, target_ip, PAYLOAD);
    stream.write_all(&request).await?;
    let mut header = [0; 2];
    let mut response = [0; PAYLOAD.len()];
    stream.read_exact(&mut header).await?;
    stream.read_exact(&mut response).await?;
    if header != [0, 0] || response != *PAYLOAD {
        return Err(invalid("unexpected VLESS response"));
    }
    Ok(stream.get_ref().1.handshake_kind())
}
fn ipv4_target(target: SocketAddr) -> io::Result<std::net::Ipv4Addr> {
    let std::net::IpAddr::V4(target_ip) = target.ip() else {
        return Err(invalid("PSK fixture expects an IPv4 echo server"));
    };
    Ok(target_ip)
}

pub(super) fn psk_request(
    target: std::net::SocketAddr,
    target_ip: std::net::Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let mut request = vec![0];
    request.extend_from_slice(uuid::Uuid::parse_str(USER_ID).unwrap().as_bytes());
    request.extend_from_slice(&[0, 1]); // empty addons, TCP
    request.extend_from_slice(&target.port().to_be_bytes());
    request.push(1); // IPv4
    request.extend_from_slice(&target_ip.octets());
    request.extend_from_slice(payload);
    request
}

pub(super) fn psk_configurations(
    keys: &CertificateFiles,
) -> (rustls::ClientConfig, Arc<rustls::ServerConfig>) {
    let cert = CertificateDer::from_pem_file(&keys.cert).unwrap();
    let key = PrivateKeyDer::from_pem_file(&keys.key).unwrap();
    let tls13 = &[&rustls::version::TLS13];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_protocol_versions(tls13)
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(tls13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    (client, Arc::new(server))
}

pub(super) fn finish_ticket_exchange(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) {
    for _ in 0..8 {
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        if !record.is_empty() {
            server.read_tls(&mut record.as_slice()).unwrap();
            server.process_new_packets().unwrap();
        }
        record.clear();
        server.write_tls(&mut record).unwrap();
        if !record.is_empty() {
            client.read_tls(&mut record.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        if !client.is_handshaking() && !server.is_handshaking() && !server.wants_write() {
            return;
        }
    }
    panic!("TLS session did not complete");
}

pub(super) fn verify_resumption(
    name: &str,
    mut client: rustls::ClientConnection,
    mut peer: rustls::ServerConnection,
) {
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    assert_eq!(
        HelloShape::parse(&hello[5..]).unwrap().extensions.last(),
        Some(&41),
        "{name}"
    );
    peer.read_tls(&mut hello.as_slice()).unwrap();
    peer.process_new_packets().unwrap();
    finish_ticket_exchange(&mut client, &mut peer);
    assert_resumed(name, &client, &peer);
}

pub(super) fn assert_resumed(
    name: &str,
    client: &rustls::ClientConnection,
    peer: &rustls::ServerConnection,
) {
    assert_eq!(
        client.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "{name}"
    );
    assert_eq!(
        peer.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "{name}"
    );
}

pub(super) fn exercise_ticket(name: &str, keys: &CertificateFiles) {
    let (plain, server) = psk_configurations(keys);
    let mut profiled = plain.clone();
    rustls::client::ClientHelloProfile::for_name(name)
        .unwrap()
        .apply(&mut profiled);
    let profiled = Arc::new(profiled);
    let connect = |config| rustls::ClientConnection::new(config, "test.local".try_into().unwrap());
    if let Err(err) = connect(profiled.clone()) {
        assert!(err.to_string().contains(EMPTY_PSK), "{name}: {err}");
    } else {
        panic!("{name} connected without a ticket");
    }
    let mut warmup = connect(Arc::new(plain.clone())).unwrap();
    let mut warmup_peer = rustls::ServerConnection::new(server.clone()).unwrap();
    finish_ticket_exchange(&mut warmup, &mut warmup_peer);

    let client = connect(profiled).unwrap();
    let peer = rustls::ServerConnection::new(server.clone()).unwrap();
    verify_resumption(name, client, peer);
}

pub(super) async fn resume_through_xray(
    name: &str,
    keys: &CertificateFiles,
    endpoint: SocketAddr,
    target: SocketAddr,
    peer: &PeerProcess,
) {
    let (plain, _) = psk_configurations(keys);
    let mut profiled = plain.clone();
    rustls::client::ClientHelloProfile::for_name(name)
        .unwrap()
        .apply(&mut profiled);
    let result = timeout(ECHO_TIMEOUT, async {
        assert_eq!(
            psk_vless_roundtrip(plain, endpoint, target).await?,
            Some(rustls::HandshakeKind::Full),
        );
        psk_vless_roundtrip(profiled, endpoint, target).await
    })
    .await
    .map_err(io::Error::from)
    .and_then(|result| result)
    .unwrap_or_else(|error| panic!("{name}: {}", peer.diagnostic(error)));
    assert_eq!(result, Some(rustls::HandshakeKind::Resumed), "{name}");
}
