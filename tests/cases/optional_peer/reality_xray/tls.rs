use super::*;

pub(super) async fn start_target(
    TargetOptions { hybrid, padded }: TargetOptions,
) -> (u16, TaskGuard) {
    let (cert, key) = certificate(padded);
    let provider = provider(hybrid);
    let acceptor = acceptor(provider, cert, key);
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(run_target(listener, acceptor));
    (port, TaskGuard(task))
}

fn certificate(padded: bool) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["cover.test".into()]).unwrap();
    if padded {
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55555, 1],
                vec![0; 5000],
            ));
    }
    let cert = params.self_signed(&key).unwrap();
    (cert, key)
}

fn provider(hybrid: bool) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if hybrid {
        vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            rustls::crypto::aws_lc_rs::kx_group::X25519,
        ]
    } else {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519]
    };
    provider
}

fn acceptor(
    provider: rustls::crypto::CryptoProvider,
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
) -> tokio_rustls::TlsAcceptor {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    config.send_tls13_tickets = 0;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

async fn run_target(listener: tokio::net::TcpListener, acceptor: tokio_rustls::TlsAcceptor) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let Ok((stream, _)) = _incoming else { break };
                let acceptor = acceptor.clone();
                children.spawn(async move {
                    let _ = timeout(Duration::from_secs(5), acceptor.accept(stream)).await;
                });
            }
            _ = children.join_next(), if !children.is_empty() => {}
        }
    }
}

async fn read_tls_record(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut bytes = vec![0; 5 + len];
    bytes[..5].copy_from_slice(&header);
    stream.read_exact(&mut bytes[5..]).await?;
    Ok(bytes)
}

fn key_shares(record: &[u8], client: bool) -> Vec<(u16, usize)> {
    let mut offset = extension_offset(record, client);
    let extensions_len = u16::from_be_bytes([record[offset], record[offset + 1]]) as usize;
    offset += 2;
    let extensions_end = offset + extensions_len;
    while offset < extensions_end {
        let id = u16::from_be_bytes([record[offset], record[offset + 1]]);
        let extension_len = u16::from_be_bytes([record[offset + 2], record[offset + 3]]) as usize;
        offset += 4;
        if id != 51 {
            offset += extension_len;
            continue;
        }
        return decode_shares(record, offset, extension_len, client);
    }
    panic!("key_share missing from captured hello");
}

fn extension_offset(record: &[u8], client: bool) -> usize {
    let mut offset = 43;
    offset += 1 + record[offset] as usize;
    if client {
        let cipher_len = u16::from_be_bytes([record[offset], record[offset + 1]]) as usize;
        offset += 2 + cipher_len;
        offset += 1 + record[offset] as usize;
    } else {
        offset += 3;
    }
    offset
}

fn decode_shares(
    record: &[u8],
    mut offset: usize,
    extension_len: usize,
    client: bool,
) -> Vec<(u16, usize)> {
    let shares_end = offset + extension_len;
    if client {
        offset += 2;
    }
    let mut shares = Vec::new();
    while offset < shares_end {
        let group = u16::from_be_bytes([record[offset], record[offset + 1]]);
        let share_len = u16::from_be_bytes([record[offset + 2], record[offset + 3]]) as usize;
        shares.push((group, share_len));
        offset += 4 + share_len;
    }
    shares
}

fn masked_server_hello(record: &[u8]) -> Vec<u8> {
    let mut masked = record.to_vec();
    let mut offset = 49 + record[43] as usize;
    while offset < record.len() {
        let id = u16::from_be_bytes([record[offset], record[offset + 1]]);
        let len = u16::from_be_bytes([record[offset + 2], record[offset + 3]]) as usize;
        if id == 51 {
            masked[offset + 8..offset + 4 + len].fill(0);
        }
        offset += 4 + len;
    }
    masked
}

pub(super) async fn start_tap(upstream: u16) -> (u16, Capture, TaskGuard) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Capture = Arc::default();
    let output = captured.clone();
    let task = tokio::spawn(run_tap(listener, upstream, captured));
    (port, output, TaskGuard(task))
}

async fn run_tap(listener: TcpListener, upstream: u16, captured: Capture) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let Ok((client, _)) = _incoming else { break };
                let captured = captured.clone();
                children.spawn(async move {
                    let _ = timeout(Duration::from_secs(15), capture(client,upstream,captured)).await;
                });
            }
            _ = children.join_next(), if !children.is_empty() => {}
        }
    }
}

async fn capture(
    mut client: tokio::net::TcpStream,
    upstream: u16,
    captured: Capture,
) -> std::io::Result<()> {
    let hello = read_tls_record(&mut client).await?;
    let mut server = TcpStream::connect(("127.0.0.1", upstream)).await?;
    server.write_all(&hello).await?;
    let mut response = Vec::new();
    for _ in 0..3 {
        response.push(read_tls_record(&mut server).await?);
    }
    captured.lock().unwrap().push((hello, response.clone()));
    client.write_all(&response.concat()).await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok::<_, io::Error>(())
}

pub(super) fn assert_captured_tls_shape(
    captured: &Capture,
    target_captured: &Capture,
    ExpectedTls {
        classical_profile,
        hybrid,
    }: ExpectedTls,
) {
    let captured = captured.lock().unwrap();
    let targets = target_captured.lock().unwrap();
    assert!(!captured.is_empty());
    for (hello, response) in captured.iter() {
        assert_offered(hello, classical_profile);
        assert_selected(response, hybrid);
        let (_, target) = targets
            .iter()
            .find(|(client, _)| client == hello)
            .expect("forwarded ClientHello capture");
        assert_eq!(
            masked_server_hello(&response[0]),
            masked_server_hello(&target[0])
        );
        assert_eq!(
            response.iter().map(Vec::len).collect::<Vec<_>>(),
            target.iter().map(Vec::len).collect::<Vec<_>>()
        );
    }
}

fn assert_offered(hello: &[u8], classical_profile: bool) {
    let offered: Vec<_> = key_shares(hello, true)
        .into_iter()
        .filter(|(g, _)| *g == 0x11ec || *g == 0x001d)
        .collect();
    let expected: &[(u16, usize)] = if classical_profile {
        &[(0x001d, 32)]
    } else {
        &[(0x11ec, 1216), (0x001d, 32)]
    };
    assert_eq!(offered, expected);
}

fn assert_selected(response: &[Vec<u8>], hybrid: bool) {
    assert_eq!(
        key_shares(&response[0], false),
        if hybrid {
            vec![(0x11ec, 1120)]
        } else {
            vec![(0x001d, 32)]
        }
    );
}
