use super::*;
type Identity = rcgen::CertifiedKey<rcgen::KeyPair>;
type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
pub(super) fn tickets() {
    let directory = tempfile::tempdir().unwrap();
    let first = certificate();
    let second = certificate();
    write_pair(directory.path(), &first);
    let source = file_source(directory.path());
    let base = tls_base(&source, "test");
    let old = source.snapshot(&base);
    write_pair(directory.path(), &second);
    source.refresh_files().unwrap();
    let current = source.snapshot(&base);
    check_old(&old, &current);
    check_current(&source, &base, &current);
    expire(&source, &base);
}
fn check_old(old: &rustls::ServerConfig, current: &rustls::ServerConfig) {
    assert!(
        old.session_storage
            .put(b"late-ticket".to_vec(), b"old-session".to_vec())
    );
    assert_eq!(
        old.session_storage.get(b"late-ticket"),
        Some(b"old-session".to_vec())
    );
    assert!(current.session_storage.get(b"late-ticket").is_none());
}
fn check_current(source: &Source, base: &rustls::ServerConfig, current: &rustls::ServerConfig) {
    assert!(
        current
            .session_storage
            .put(b"current-ticket".to_vec(), b"current-session".to_vec())
    );
    assert_eq!(
        source.snapshot(base).session_storage.get(b"current-ticket"),
        Some(b"current-session".to_vec())
    );
}
fn expire(source: &Source, base: &rustls::ServerConfig) {
    source.material.write().as_mut().unwrap().not_after = now() - 1;
    assert!(!source.snapshot(base).session_storage.can_cache());
    assert!(
        source
            .snapshot(base)
            .session_storage
            .get(b"current-ticket")
            .is_none()
    );
}
pub(super) async fn tls() {
    tokio::time::timeout(Duration::from_secs(15), rotate_tls())
        .await
        .unwrap();
}
async fn rotate_tls() {
    let dir = tempfile::tempdir().unwrap();
    let first = certificate();
    let second = certificate();
    write_pair(dir.path(), &first);
    let source = file_source(dir.path());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let base = tls_base(&source, "test");
    let server_source = source.clone();
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(serve(listener, server_source, base));
    round_trip(dir.path(), &source, address, &first, &second).await;
    servers.shutdown().await;
}
async fn serve(
    listener: tokio::net::TcpListener,
    server_source: Arc<Source>,
    base: Arc<rustls::ServerConfig>,
) {
    let mut connections = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let (stream, _) = listener.accept().await.unwrap();
        let connection = rustls::ServerConnection::new(server_source.snapshot(&base)).unwrap();
        connections.spawn(echo(stream, connection));
    }
    while connections.join_next().await.is_some() {}
}
async fn echo(stream: tokio::net::TcpStream, connection: rustls::ServerConnection) {
    let mut stream = crate::crypto::CryptoTlsStream::handshake(
        stream,
        crate::crypto::TlsConnection::new(connection),
        crate::crypto::TlsReadMode::Stream,
        &[],
    )
    .await
    .unwrap();
    let mut bytes = [0; 4];
    while stream.read_exact(&mut bytes).await.is_ok() {
        stream.write_all(&bytes).await.unwrap();
        stream.flush().await.unwrap();
    }
}
async fn round_trip(
    dir: &Path,
    source: &Source,
    address: std::net::SocketAddr,
    first: &Identity,
    second: &Identity,
) {
    let connector = tokio_rustls::TlsConnector::from(tls_client(&[first, second], "test"));
    let mut old = connect(&connector, address, first).await;
    old.write_all(b"one!").await.unwrap();
    let mut bytes = [0; 4];
    old.read_exact(&mut bytes).await.unwrap();
    write_pair(dir, second);
    source.refresh_files().unwrap();
    let mut new = connect(&connector, address, second).await;
    for stream in [&mut old, &mut new] {
        stream.write_all(b"two!").await.unwrap();
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"two!");
    }
    drop(old);
    drop(new);
}
async fn connect(
    connector: &tokio_rustls::TlsConnector,
    address: std::net::SocketAddr,
    first: &Identity,
) -> Stream {
    let old = connector
        .connect(
            "proxy.test".try_into().unwrap(),
            tokio::net::TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        old.get_ref().1.peer_certificates().unwrap()[0],
        *first.cert.der()
    );
    old
}
pub(super) async fn quic() {
    tokio::time::timeout(Duration::from_secs(15), rotate_quic())
        .await
        .unwrap();
}
async fn rotate_quic() {
    let dir = tempfile::tempdir().unwrap();
    let first = certificate();
    let second = certificate();
    write_pair(dir.path(), &first);
    let source = file_source(dir.path());
    let server = quic_server(&source);
    let address = server.local_addr().unwrap();
    let client = quic_client(&first, &second);
    let first_pair = connections(&client, &server).await;
    write_pair(dir.path(), &second);
    source.refresh_files().unwrap();
    let next_pair = connections(&client, &server).await;
    check_peer(&next_pair.0, &second);
    send_data(&first_pair).await;
    send_data(&next_pair).await;

    assert_eq!(server.local_addr().unwrap(), address);
    close(client, server).await;
}
async fn close(client: quinn::Endpoint, server: quinn::Endpoint) {
    client.close(0u32.into(), b"done");
    server.close(0u32.into(), b"done");
    client.wait_idle().await;
    server.wait_idle().await;
}
fn quic_server(source: &Arc<Source>) -> quinn::Endpoint {
    let mut base = (*tls_base(source, "test")).clone();
    base.max_early_data_size = u32::MAX;
    let config = quinn::ServerConfig::with_crypto(
        quic_config(Arc::new(base), Some(source.clone())).unwrap(),
    );
    quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}
fn quic_client(first: &Identity, second: &Identity) -> quinn::Endpoint {
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let config =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_client(&[first, second], "test"))
            .unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
    client
}
type Connections = (quinn::Connection, quinn::Connection);
async fn connections(client: &quinn::Endpoint, server: &quinn::Endpoint) -> Connections {
    let address = server.local_addr().unwrap();
    let first_connect = client.connect(address, "proxy.test").unwrap();
    let (old, accepted) = tokio::join!(first_connect, async {
        server.accept().await.unwrap().await
    });
    let old = old.unwrap();
    let accepted = accepted.unwrap();
    (old, accepted)
}
fn check_peer(new: &quinn::Connection, second: &Identity) {
    let peer = new
        .peer_identity()
        .unwrap()
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .unwrap();
    assert_eq!(peer[0], *second.cert.der());
}
async fn send_data((outgoing, incoming): &Connections) {
    let mut send = outgoing.open_uni().await.unwrap();
    send.write_all(b"still connected").await.unwrap();
    send.finish().unwrap();
    let mut recv = incoming.accept_uni().await.unwrap();
    assert_eq!(recv.read_to_end(1024).await.unwrap(), b"still connected");
}
