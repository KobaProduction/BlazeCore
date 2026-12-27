use super::*;

pub(super) async fn check_direction<'a>(
    engines: (&str, Engine<'_>, Engine<'_>),
    names: impl Iterator<Item = &'a String>,
    keys: &CertificateFiles,
    target: SocketAddr,
    failures: &mut Vec<String>,
) {
    let (label, server_engine, client_engine) = engines;
    let (_server, endpoint) = launch_server(server_engine, keys).await;
    for name in names {
        if let Err(error) = exchange_echo(client_engine, endpoint, target, name, keys).await {
            failures.push(format!("{label} {name:?}: {error}"));
        }
    }
}

pub(super) async fn check_vless_profiles(selected: impl Fn(&str) -> bool) {
    let (catalog, binary) = reference();
    let keys = CertificateFiles::new().unwrap();
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let mut failures = Vec::new();
    let engines = [Engine::Xray(&binary), Engine::BlazeCore];
    for direction in [
        ("BlazeCore -> Xray", engines[0], engines[1]),
        ("Xray -> BlazeCore", engines[1], engines[0]),
    ] {
        let names = catalog
            .fingerprints
            .iter()
            .filter(|name| catalog.supports_cold_exchange(name) && selected(name));
        check_direction(direction, names, &keys, echo.local_addr(), &mut failures).await;
    }
    assert_exchanges(failures);
}

fn assert_exchanges(failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "VLESS data exchange failures:\n{}",
        failures.join("\n")
    );
}

pub(super) async fn launch_server(
    server_engine: Engine<'_>,
    keys: &CertificateFiles,
) -> (PeerProcess, SocketAddr) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = reservation.local_addr().unwrap();
    let config = server_engine.server_config(endpoint, keys);
    let mut server = PeerProcess::start(server_engine, &config, reservation).unwrap();
    timeout(TIMEOUT, wait_for_listener(&mut server.guard, endpoint))
        .await
        .unwrap()
        .unwrap();
    (server, endpoint)
}

pub(super) async fn exchange_echo(
    engine: Engine<'_>,
    server: SocketAddr,
    target: SocketAddr,
    name: &str,
    keys: &CertificateFiles,
) -> io::Result<()> {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let config = pinned_client_config(engine, socks, server, name, keys);
    let mut peer = PeerProcess::start(engine, &config, reservation)?;
    let result = timeout(ECHO_TIMEOUT, async {
        wait_for_proxy(&mut peer.guard, socks).await?;
        check_echo(socks, target).await
    })
    .await
    .map_err(io::Error::from)
    .and_then(|result| result);
    result.map_err(|error| peer.diagnostic(error))
}
async fn check_echo(socks: SocketAddr, target: SocketAddr) -> io::Result<()> {
    let mut stream = connect(socks, target).await?;
    const PAYLOAD: &[u8] = b"xray and blazecore vless tls fixture";
    stream.write_all(PAYLOAD).await?;
    let mut response = [0; PAYLOAD.len()];
    stream.read_exact(&mut response).await?;
    if response != PAYLOAD {
        return Err(invalid("echo mismatch"));
    }
    Ok(())
}

pub(super) fn pinned_client_config(
    engine: Engine<'_>,
    socks: SocketAddr,
    server: SocketAddr,
    name: &str,
    keys: &CertificateFiles,
) -> Value {
    let mut config = engine.config(socks, server, name);
    match engine {
        Engine::Xray(_) => {
            let tls = &mut config["outbounds"][0]["streamSettings"]["tlsSettings"];
            tls["serverName"] = "test.local".into();
            tls["pinnedPeerCertSha256"] = keys.sha256.clone().into();
        }
        Engine::BlazeCore => {
            let tls = &mut config[0]["rules"][0]["client_chain"][0]["protocol"];
            tls["sni_hostname"] = "test.local".into();
            tls["verify"] = false.into();
            tls["server_fingerprints"] = json!([keys.sha256]);
        }
    }
    config
}

pub(super) fn draft_only_server(keys: &CertificateFiles, name: &str) -> tokio_rustls::TlsAcceptor {
    let mut client = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    rustls::client::ClientHelloProfile::for_name(name)
        .unwrap()
        .apply(&mut client);
    let mut provider = client.crypto_provider().as_ref().clone();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519Kyber768Draft00);
    assert_eq!(provider.kx_groups.len(), 1);
    let cert = CertificateDer::from_pem_file(&keys.cert).unwrap();
    let key = PrivateKeyDer::from_pem_file(&keys.key).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(server))
}

pub(super) async fn check_draft(
    tls: &tokio_rustls::TlsAcceptor,
    listener: &TcpListener,
    socks: SocketAddr,
    peer: &mut PeerProcess,
) -> io::Result<()> {
    wait_for_proxy(&mut peer.guard, socks).await?;
    let _client = begin_socks(socks).await?;
    let (socket, _) = listener.accept().await?;
    let stream = tls.accept(socket).await?;
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), rustls::NamedGroup::X25519Kyber768Draft00);
    Ok::<_, io::Error>(())
}

pub(super) async fn wait_for_listener(
    peer: &mut ProcessGuard,
    endpoint: SocketAddr,
) -> io::Result<()> {
    loop {
        if let Some(status) = peer.try_wait()? {
            return Err(io::Error::other(format!("server exited: {status}")));
        }
        if TcpStream::connect(endpoint).await.is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}
