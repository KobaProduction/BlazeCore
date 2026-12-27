use super::*;

async fn relay_capturing(
    mut reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    captures: Captures,
    index: usize,
) -> io::Result<()> {
    let mut bytes = [0; 8192];
    loop {
        let n = reader.read(&mut bytes).await?;
        if n == 0 {
            break;
        }
        {
            let mut captures = captures.lock().unwrap();
            let recorded = n.min((256 * 1024usize).saturating_sub(captures[index].len()));
            captures[index].extend_from_slice(&bytes[..recorded]);
        }
        writer.write_all(&bytes[..n]).await?;
    }
    writer.shutdown().await
}

pub(super) async fn tap(upstream: u16) -> (u16, Captures, Task) {
    let (port, uplink, _, task) = tap_both(upstream).await;
    (port, uplink, task)
}

pub(super) async fn tap_both(upstream: u16) -> (u16, Captures, Captures, Task) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let uplink: Captures = Arc::default();
    let uplink_output = uplink.clone();
    let downlink: Captures = Arc::default();
    let downlink_output = downlink.clone();
    let task = tokio::spawn(run_tap(listener, upstream, uplink, downlink));
    (port, uplink_output, downlink_output, Task(task))
}

async fn relay_connection(
    client: tokio::net::TcpStream,
    upstream: u16,
    uplink: Captures,
    downlink: Captures,
) -> std::io::Result<()> {
    let index = {
        let mut uplink = uplink.lock().unwrap();
        let mut downlink = downlink.lock().unwrap();
        let index = uplink.len();
        uplink.push(Vec::new());
        downlink.push(Vec::new());
        index
    };
    let server = TcpStream::connect(("127.0.0.1", upstream)).await?;
    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();
    tokio::try_join!(
        relay_capturing(cr, sw, uplink, index),
        relay_capturing(sr, cw, downlink, index)
    )?;
    Ok::<_, io::Error>(())
}

pub(super) async fn echo() -> (u16, Arc<AtomicUsize>, Task) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    let task = tokio::spawn(run_echo(listener, count));
    (port, connections, Task(task))
}

async fn run_echo(listener: tokio::net::TcpListener, count: Arc<AtomicUsize>) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let Ok((mut io, _)) = _incoming else { break };
                count.fetch_add(1, Ordering::SeqCst);
                children.spawn(async move {
                    let (mut r, mut w) = io.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
            _ = children.join_next(), if !children.is_empty() => {}
        }
    }
}

pub(super) async fn socks_connect(port: u16, target: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    authenticate(&mut stream).await?;
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.to_be_bytes());
    stream.write_all(&request).await?;
    read_connect_reply(&mut stream).await?;
    Ok(stream)
}
async fn read_connect_reply(stream: &mut TcpStream) -> io::Result<()> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[..3] != [5, 0, 0] {
        return Err(io::Error::other(format!(
            "SOCKS connect rejected: {header:?}"
        )));
    }
    let len = match header[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => return Err(io::Error::other("invalid SOCKS address")),
    };
    stream.read_exact(&mut vec![0; len + 2]).await?;
    Ok(())
}

async fn authenticate(stream: &mut TcpStream) -> io::Result<()> {
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS authentication rejected"));
    }
    Ok(())
}

pub(super) async fn exchange(port: u16, target: u16, data: &[u8]) -> io::Result<()> {
    timeout(LIMIT, exchange_data(port, target, data))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "encrypted roundtrip timed out"))?
}

async fn exchange_data(port: u16, target: u16, data: &[u8]) -> std::io::Result<()> {
    let mut stream = socks_connect(port, target).await?;
    let (mut r, mut w) = stream.split();
    let (_, bytes) = tokio::try_join!(
        async {
            w.write_all(data).await?;
            w.flush().await
        },
        async {
            let mut bytes = vec![0; data.len()];
            r.read_exact(&mut bytes).await?;
            Ok::<_, io::Error>(bytes)
        }
    )?;
    if bytes != data {
        return Err(io::Error::other("payload mismatch"));
    }
    Ok(())
}

pub(super) async fn tls_echo(tls12: bool) -> (u16, tokio_rustls::TlsConnector, Task) {
    let (server, client) = tls_config(tls12);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(run_tls_echo(listener, acceptor));
    (
        port,
        tokio_rustls::TlsConnector::from(Arc::new(client)),
        Task(task),
    )
}

async fn run_tls_echo(listener: tokio::net::TcpListener, acceptor: tokio_rustls::TlsAcceptor) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let Ok((stream, _)) = _incoming else { break };
                let acceptor = acceptor.clone();
                children.spawn(async move {
                    let mut stream = acceptor.accept(stream).await?;
                    let (mut r, mut w) = tokio::io::split(&mut stream);
                    tokio::io::copy(&mut r, &mut w).await?;
                    w.shutdown().await?;
                    Ok::<_, io::Error>(())
                });
            }
            _ = children.join_next(), if !children.is_empty() => {}
        }
    }
}

fn tls_config(tls12: bool) -> (rustls::ServerConfig, rustls::ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let versions = if tls12 {
        &[&rustls::version::TLS12][..]
    } else {
        &[&rustls::version::TLS13][..]
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client = tls_echo_client(provider, versions, cert.cert.der().clone());
    (server, client)
}

fn tls_echo_client(
    provider: Arc<rustls::crypto::CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    cert: CertificateDer<'static>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

async fn run_tap(
    listener: tokio::net::TcpListener,
    upstream: u16,
    uplink: Captures,
    downlink: Captures,
) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let Ok((client, _)) = _incoming else { break };
                let uplink = uplink.clone();
                let downlink = downlink.clone();
                children.spawn(relay_connection(client,upstream,uplink,downlink));
            }
            _ = children.join_next(), if !children.is_empty() => {}
        }
    }
}
