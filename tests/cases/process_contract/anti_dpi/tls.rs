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

#[derive(Default)]
pub(super) struct ClientHelloRecords {
    pub(super) wire: Vec<u8>,
    pub(super) payload: Vec<u8>,
    pub(super) record_lengths: Vec<usize>,
}

pub(super) async fn read_client_hello(
    io: &mut (impl tokio::io::AsyncRead + Unpin),
) -> ClientHelloRecords {
    let mut hello = ClientHelloRecords::default();
    loop {
        append_hello_record(io, &mut hello).await;
        if let Some(&[kind, hi, mid, lo]) = hello.payload.first_chunk::<4>() {
            assert_eq!(kind, 1);
            let expected = 4 + u32::from_be_bytes([0, hi, mid, lo]) as usize;
            assert!(hello.payload.len() <= expected);
            if hello.payload.len() == expected {
                return hello;
            }
        }
    }
}

async fn append_hello_record(
    io: &mut (impl tokio::io::AsyncRead + Unpin),
    hello: &mut ClientHelloRecords,
) {
    let mut header = [0; 5];
    io.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[22, 3]);
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let start = hello.payload.len();
    assert!(len != 0 && start + len <= 64 * 1024);
    hello.payload.resize(start + len, 0);
    io.read_exact(&mut hello.payload[start..]).await.unwrap();
    hello.wire.extend_from_slice(&header);
    hello.wire.extend_from_slice(&hello.payload[start..]);
    hello.record_lengths.push(len);
}

pub(super) async fn relay_tls_record(
    gateway: &TcpListener,
    origin: SocketAddr,
    filter: bool,
) -> u16 {
    let (inbound, _) = gateway.accept().await.unwrap();
    relay_tls_stream(inbound, origin, filter).await
}

async fn relay_tls_stream(
    mut inbound: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    origin: SocketAddr,
    filter: bool,
) -> u16 {
    let mut record_header = [0; 5];
    inbound.read_exact(&mut record_header).await.unwrap();
    assert_eq!(&record_header[..2], &[22, 3]);
    let len = u16::from_be_bytes([record_header[3], record_header[4]]);
    if filter && len > 4 {
        // Split writes can still be in flight. Reject only after consuming the whole ClientHello.
        read_client_hello(&mut record_header.as_slice().chain(&mut inbound)).await;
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

#[tokio::test]
async fn filter_waits_for_the_last_client_hello_fragment_before_rejecting() {
    use futures::FutureExt;
    let (mut client, gateway) = tokio::io::duplex(32);
    let relay = relay_tls_stream(gateway, "127.0.0.1:0".parse().unwrap(), true);
    tokio::pin!(relay);
    client.write_all(&[22, 3, 1, 0, 8]).await.unwrap();
    assert!(relay.as_mut().now_or_never().is_none());
    client.write_all(&[1, 0, 0, 8, 3, 3, 1, 2]).await.unwrap();
    assert!(relay.as_mut().now_or_never().is_none());
    assert!(client.read_u8().now_or_never().is_none());
    client
        .write_all(&[22, 3, 1, 0, 4, 3, 4, 5, 6])
        .await
        .unwrap();
    assert_eq!(relay.as_mut().now_or_never(), Some(8));
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}
