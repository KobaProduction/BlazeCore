use super::*;
pub(super) struct ScriptedIo {
    pub(super) reads: VecDeque<bytes::Bytes>,
}

impl AsyncRead for ScriptedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(chunk) = this.reads.front_mut() else {
            return Poll::Pending;
        };
        let len = buf.remaining().min(chunk.len());
        buf.put_slice(&chunk[..len]);
        chunk.advance(len);
        if chunk.is_empty() {
            this.reads.pop_front();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ScriptedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for ScriptedIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for ScriptedIo {}

#[derive(Default)]
pub(super) struct WriteGate {
    pub(super) blocked: bool,
    pub(super) flush_blocked: bool,
    pub(super) output: Vec<u8>,
}

pub(super) struct GatedIo {
    pub(super) input: ScriptedIo,
    pub(super) gate: Arc<std::sync::Mutex<WriteGate>>,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().input).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut gate = self.gate.lock().unwrap();
        if gate.blocked {
            return Poll::Pending;
        }
        gate.output.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.gate.lock().unwrap().flush_blocked {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl AsyncPing for GatedIo {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for GatedIo {}
#[derive(Clone, Copy, Debug)]
pub(super) enum Backend {
    Tls12,
    Tls13,
    Reality,
}

pub(super) const BACKENDS: [Backend; 3] = [Backend::Tls12, Backend::Tls13, Backend::Reality];

pub(super) fn new_connections(backend: Backend) -> (TlsConnection, TlsConnection) {
    let version = match backend {
        Backend::Tls12 => &rustls::version::TLS12,
        Backend::Tls13 => &rustls::version::TLS13,
        Backend::Reality => return reality_connections(),
    };
    tls_connections(version)
}
fn tls_connections(
    version: &'static rustls::SupportedProtocolVersion,
) -> (TlsConnection, TlsConnection) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_protocol_versions(&[version])
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.send_tls13_tickets = 0;
    let client = tls_client(version, roots);
    let server = TlsConnection::new(rustls::ServerConnection::new(Arc::new(config)).unwrap());
    (client, server)
}
fn tls_client(
    version: &'static rustls::SupportedProtocolVersion,
    roots: rustls::RootCertStore,
) -> TlsConnection {
    let client_config = rustls::ClientConfig::builder_with_protocol_versions(&[version])
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnection::new(
        rustls::ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
            .unwrap(),
    )
}
fn reality_client(private_key: &[u8; 32]) -> TlsConnection {
    use aws_lc_rs::agreement;
    let public_key = agreement::PrivateKey::from_private_key(&agreement::X25519, private_key)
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
fn reality_connections() -> (TlsConnection, TlsConnection) {
    let private_key = [1; 32];
    let mut client = reality_client(&private_key);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let server = RealityServerConfig {
        mldsa65_key: None,
        private_key,
        short_ids: vec![[0; 8]],
        dest: NetLocation::new(Address::Hostname("localhost".into()), 443),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: Vec::new(),
    }
    .authenticate_client_hello(&hello)
    .unwrap()
    .into_connection(&crate::reality::default_target_records(&hello[44..76]))
    .unwrap();
    (client, server)
}
pub(super) fn connection_pair(backend: Backend) -> (TlsConnection, TlsConnection) {
    let (mut client, mut server) = new_connections(backend);
    for _ in 0..8 {
        transfer_tls(&mut client, &mut server);
        transfer_tls(&mut server, &mut client);
        if !client.is_handshaking() && !server.is_handshaking() {
            return (client, server);
        }
    }
    panic!("in-memory TLS handshake did not finish");
}

pub(super) fn transfer_tls(sender: &mut TlsConnection, receiver: &mut TlsConnection) {
    let mut bytes = Vec::new();
    sender.write_tls(&mut bytes).unwrap();
    if !bytes.is_empty() {
        receiver.feed(&bytes).unwrap();
    }
}

pub(super) fn encrypt(session: &mut TlsConnection, plaintext: &[u8]) -> Vec<u8> {
    session.writer().write_all(plaintext).unwrap();
    let mut ciphertext = Vec::new();
    session.write_tls(&mut ciphertext).unwrap();
    ciphertext
}

pub(super) fn inner_server_hello() -> bytes::Bytes {
    let (mut client, mut server) = new_connections(Backend::Tls13);
    transfer_tls(&mut client, &mut server);
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    let mut deframer = TlsDeframer::new();
    deframer.feed(&flight);
    deframer.next_record().unwrap().unwrap()
}

pub(super) fn assert_buffered_reads(stream: &mut (impl AsyncRead + Unpin), expected: &[u8]) {
    let mut received = Vec::new();
    let mut cx = Context::from_waker(noop_waker_ref());
    while received.len() < expected.len() {
        let mut bytes = [0; 3];
        let mut buf = ReadBuf::new(&mut bytes);
        match Pin::new(&mut *stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(())) => {}
            result => panic!("expected buffered data: {result:?}"),
        }
        assert!(!buf.filled().is_empty());
        received.extend_from_slice(buf.filled());
    }
    assert_eq!(received, expected);

    let mut bytes = [0; 3];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(Pin::new(stream).poll_read(&mut cx, &mut buf).is_pending());
    assert!(buf.filled().is_empty());
}
