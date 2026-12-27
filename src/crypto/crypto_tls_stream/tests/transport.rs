use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
type Stream = CryptoTlsStream<DuplexStream>;
pub(super) async fn cert_errors() {
    use aws_lc_rs::agreement;
    let public_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &[1; 32])
        .unwrap()
        .compute_public_key()
        .unwrap();
    let config = config();
    for (mode, preread) in [
        (TlsReadMode::Stream, false),
        (TlsReadMode::PreserveRecords, false),
        (TlsReadMode::Stream, true),
    ] {
        let (client, flight) = hello(&config, public_key.as_ref().try_into().unwrap());
        reject(client, flight, mode, preread).await;
    }
}
fn config() -> Arc<rustls::ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap(),
    )
}
fn hello(
    server_config: &Arc<rustls::ServerConfig>,
    public_key: [u8; 32],
) -> (TlsConnection, Vec<u8>) {
    let mut client = crate::reality::RealityClientConfig {
        fingerprint: None,
        mldsa65_verify: None,
        public_key,
        short_id: [0; 8],
        server_name: "localhost".try_into().unwrap(),
        cipher_suites: Vec::new(),
    }
    .create_connection()
    .unwrap();
    let mut server =
        TlsConnection::new(rustls::ServerConnection::new(server_config.clone()).unwrap());
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.feed(&hello).unwrap();
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    (client, flight)
}
async fn reject(client: TlsConnection, flight: Vec<u8>, mode: TlsReadMode, preread: bool) {
    let (io, mut peer) = tokio::io::duplex(65536);
    if !preread {
        peer.write_all(&flight).await.unwrap();
    }
    let error = CryptoTlsStream::handshake(io, client, mode, if preread { &flight } else { &[] })
        .await
        .err()
        .expect("a real target certificate must not authenticate REALITY");
    check_error(error);
    let mut output = Vec::new();
    peer.read_to_end(&mut output).await.unwrap();
    // Record-preserving reads may send a compatibility CCS before the certificate arrives.
    assert!(
        output.is_empty() || output == [20, 3, 3, 0, 1, 1],
        "failed REALITY authentication must not send alerts: {output:?}"
    );
}
fn check_error(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .starts_with("reality client error processing new packets:")
    );
}
pub(super) async fn shutdown() {
    let (client, server) = crate::reality::established_pair();
    let (io, peer) = tokio::io::duplex(16);
    let mut sender = CryptoTlsStream::new(io, client, None);
    let receiver = CryptoTlsStream::new(peer, server, None);
    let payload = vec![42; 40_000];
    sender.write_all(&payload).await.unwrap();
    assert!(sender.session.wants_write());
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(Pin::new(&mut sender).poll_shutdown(&mut cx).is_pending());
    finish(sender, receiver, payload).await;
}
async fn finish(mut sender: Stream, mut receiver: Stream, payload: Vec<u8>) {
    let mut received = Vec::new();
    let (shutdown, read) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(sender.shutdown(), receiver.read_to_end(&mut received))
    })
    .await
    .unwrap();
    shutdown.unwrap();
    read.unwrap();
    assert_eq!(received, payload);
}
#[cfg(target_os = "linux")]
pub(super) async fn plain_tcp() {
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (socket, peer) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let _peer = peer.unwrap();
    let session = completed_reality_connection();
    let mut stream = CryptoTlsStream::new(socket.unwrap(), session, Some(TlsDeframer::new()));
    assert!(stream.plain_tcp().is_none());
    stream.start_raw_read().unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.start_raw_write(b"").unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.flush().await.unwrap();
    assert!(stream.plain_tcp().is_some());
    drain_and_close(stream).await;
}
#[cfg(target_os = "linux")]
async fn drain_and_close(mut stream: CryptoTlsStream<tokio::net::TcpStream>) {
    stream.input = TlsInput::Raw(Bytes::from_static(b"transport tail"));
    assert!(stream.plain_tcp().is_none());
    let mut tail = [0; 14];
    stream.read_exact(&mut tail[..1]).await.unwrap();
    assert!(stream.plain_tcp().is_none());
    stream.read_exact(&mut tail[1..]).await.unwrap();
    assert_eq!(&tail, b"transport tail");
    assert!(stream.plain_tcp().is_some());

    stream.need_flush = true;
    assert!(stream.plain_tcp().is_none());
    stream.flush().await.unwrap();
    // TLS responses queued after DIRECT must not be sent on the raw wire.
    stream.session.send_close_notify();
    assert!(stream.plain_tcp().is_some());
    closed(stream);
}
#[cfg(target_os = "linux")]
fn closed(mut stream: CryptoTlsStream<tokio::net::TcpStream>) {
    for state in [
        TlsState::ReadShutdown,
        TlsState::WriteShutdown,
        TlsState::FullyShutdown,
    ] {
        stream.state = state;
        assert!(stream.plain_tcp().is_none());
    }
}
pub(super) fn ordinary_connections() -> (TlsConnection, TlsConnection) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let client = client(roots);
    let server =
        TlsConnection::new(rustls::ServerConnection::new(Arc::new(server_config)).unwrap());
    (client, server)
}
fn client(roots: rustls::RootCertStore) -> TlsConnection {
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnection::new(
        rustls::ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
            .unwrap(),
    )
}
pub(super) fn completed_ordinary_connections() -> (TlsConnection, TlsConnection) {
    let (mut client, mut server) = ordinary_connections();
    for _ in 0..8 {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.feed(&wire).unwrap();
        wire.clear();
        server.write_tls(&mut wire).unwrap();
        client.feed(&wire).unwrap();
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!client.wants_write() && !server.wants_write());
    (client, server)
}
pub(super) enum AlertSender {
    Client,
    Server,
}
pub(super) async fn alert(sender: AlertSender, drain_first: bool) {
    use std::io::Read;
    let (client, server) = completed_ordinary_connections();
    let (sender, mut receiver) = match sender {
        AlertSender::Server => (server, client),
        AlertSender::Client => (client, server),
    };
    let (io, mut peer) = tokio::io::duplex(16);
    let mut stream = CryptoTlsStream::new(io, sender, None);
    let payload = [42; 1000];
    stream.write_all(&payload).await.unwrap();
    assert!(stream.session.wants_write());
    invalid_record(&mut stream, &mut peer).await;
    let wire = drain(stream, peer, drain_first).await;
    let error = receiver.feed(&wire).unwrap_err();
    assert!(error.to_string().contains("BadRecordMac"), "{error}");
    let mut received = [0; 1000];
    receiver.reader().read_exact(&mut received).unwrap();
    assert_eq!(received, payload);
}
async fn invalid_record(stream: &mut Stream, peer: &mut DuplexStream) {
    peer.write_all(&[23, 3, 3, 0, 1, 0]).await.unwrap();
    assert_eq!(
        stream.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(stream.session.wants_write());
}
async fn drain(stream: Stream, mut peer: DuplexStream, drain_first: bool) -> Vec<u8> {
    let mut wire = Vec::new();
    let (shutdown, read) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            close_after_alert(stream, drain_first),
            peer.read_to_end(&mut wire)
        )
    })
    .await
    .unwrap();
    assert_eq!(shutdown.unwrap_err().kind(), io::ErrorKind::InvalidData);
    read.unwrap();
    wire
}

async fn close_after_alert(mut stream: Stream, drain_first: bool) -> io::Result<()> {
    use futures::future::poll_fn;
    if drain_first {
        poll_fn(|cx| stream.poll_drain_tls(cx)).await.unwrap();
    }
    let result = stream.shutdown().await;
    drop(stream);
    result
}
pub(super) async fn vectored() {
    let (mut stream, peer) = vectored_pair().await;
    check_empty(&mut stream).await;
    let payload: Vec<u8> = (0..70000).map(|i| (i ^ (i >> 8)) as u8).collect();
    let mut slices = [
        io::IoSlice::new(b""),
        io::IoSlice::new(&payload[..9]),
        io::IoSlice::new(&payload[9..40000]),
        io::IoSlice::new(&payload[40000..]),
    ];
    write_slices(&mut stream, &mut slices).await;
    stream.shutdown().await.unwrap();
    assert_eq!(peer.await.unwrap(), payload);
    assert_eq!(
        stream.write_vectored(&slices).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

async fn vectored_pair() -> (Stream, tokio::task::JoinHandle<Vec<u8>>) {
    let (client, server) = ordinary_connections();
    let (client_io, server_io) = tokio::io::duplex(256);
    let peer = tokio::spawn(async move {
        let mut stream = CryptoTlsStream::handshake(server_io, server, TlsReadMode::Stream, &[])
            .await
            .unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        received
    });
    let stream = CryptoTlsStream::handshake(client_io, client, TlsReadMode::Stream, &[])
        .await
        .unwrap();
    (stream, peer)
}
async fn check_empty(stream: &mut Stream) {
    assert!(stream.is_write_vectored());
    assert_eq!(
        stream
            .write_vectored(&[io::IoSlice::new(b"")])
            .await
            .unwrap(),
        0
    );
}
async fn write_slices(stream: &mut Stream, slices: &mut [io::IoSlice<'_>]) {
    let mut remaining = &mut slices[..];
    while !remaining.is_empty() {
        let written = stream.write_vectored(remaining).await.unwrap();
        assert!(written > 0);
        io::IoSlice::advance_slices(&mut remaining, written);
    }
}
pub(super) fn fallback() {
    let stream = CryptoTlsStream::new(PendingWriteIo, completed_reality_connection(), None);
    assert!(!stream.is_write_vectored());
    let mut cx = Context::from_waker(noop_waker_ref());
    let data = [7; 16384];
    let slices = [
        io::IoSlice::new(b""),
        io::IoSlice::new(&data),
        io::IoSlice::new(&data),
    ];
    blocked(stream, &mut cx, &slices);
}
fn blocked(
    mut stream: CryptoTlsStream<PendingWriteIo>,
    cx: &mut Context<'_>,
    slices: &[io::IoSlice<'_>],
) {
    let mut accepted = 0;
    let mut blocked = false;
    for _ in 0..16 {
        match Pin::new(&mut stream).poll_write_vectored(cx, slices) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0);
                accepted += n;
            }
            Poll::Pending => {
                blocked = true;
                break;
            }
            Poll::Ready(Err(error)) => panic!("unexpected error: {error}"),
        }
    }
    assert!(blocked);
    assert!(accepted > 0 && accepted <= 65536);
}
pub(super) async fn raw_vectors() {
    let (io, mut peer) = tokio::io::duplex(8);
    let mut stream = CryptoTlsStream::new(io, completed_reality_connection(), None);
    stream.start_raw_write(b"last encrypted bytes").unwrap();
    let mut expected = stream.raw_write_prefix.as_ref().unwrap().to_vec();
    expected.extend_from_slice(b"raw bytes");
    let mut received = vec![0; expected.len()];
    let mut slices = [io::IoSlice::new(b"raw "), io::IoSlice::new(b"bytes")];
    stalled(&mut stream, &slices);
    let send = async {
        write_slices(&mut stream, &mut slices).await;
        stream.flush().await.unwrap();
    };
    let ((), read) = tokio::join!(send, peer.read_exact(&mut received));
    read.unwrap();
    assert_eq!(received, expected);
}
fn stalled(stream: &mut Stream, slices: &[io::IoSlice<'_>]) {
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        Pin::new(&mut *stream)
            .poll_write_vectored(&mut cx, slices)
            .is_pending()
    );
    assert!(stream.is_write_vectored());
}
