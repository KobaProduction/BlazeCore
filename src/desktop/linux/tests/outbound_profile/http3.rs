use super::*;
use quinn::Runtime as _;
#[derive(Debug)]
struct InitialDatagram {
    bytes: Box<[u8]>,
    observed: usize,
}

type InitialWitness = Arc<Mutex<BTreeMap<SocketAddr, InitialDatagram>>>;

#[derive(Debug)]
struct ObservedPeerSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    initial: InitialWitness,
}

impl ObservedPeerSocket {
    fn observe(&self, source: SocketAddr, packet: &[u8]) {
        let mut initial = self.initial.lock();
        match initial.get_mut(&source) {
            Some(first) if first.bytes.as_ref() == packet => {
                first.observed += 1;
            }
            None if quic_initial_envelope(packet) => {
                initial.insert(
                    source,
                    InitialDatagram {
                        bytes: packet.into(),
                        observed: 1,
                    },
                );
            }
            _ => {}
        }
    }
}

impl AsyncUdpSocket for ObservedPeerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, metadata))?;
        for (buffer, meta) in buffers.iter().zip(metadata).take(count) {
            for packet in buffer[..meta.len].chunks(meta.stride.max(1)) {
                self.observe(meta.addr, packet);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub(super) struct H3Peer {
    pub(super) endpoint: quinn::Endpoint,
    host: String,
    ca: rustls::pki_types::CertificateDer<'static>,
    pub(super) ca_pem: String,
    initial: InitialWitness,
}

pub(super) fn http3_peer(host: &str) -> io::Result<H3Peer> {
    let cert = rcgen::generate_simple_self_signed(vec![host.into()]).map_err(io::Error::other)?;
    let ca = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let crypto = server_crypto(ca.clone(), key)?;
    let (endpoint, initial) = endpoint(crypto)?;
    Ok(H3Peer {
        endpoint,
        host: host.into(),
        ca,
        ca_pem: cert.cert.pem(),
        initial,
    })
}

fn server_crypto(
    ca: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivatePkcs8KeyDer<'static>,
) -> io::Result<quinn::crypto::rustls::QuicServerConfig> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![ca], key.into())
    .map_err(io::Error::other)?;
    tls.alpn_protocols.push(b"h3".to_vec());
    quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(io::Error::other)
}

fn http3_client_tls(peer: &H3Peer) -> io::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(peer.ca.clone()).map_err(io::Error::other)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Both lanes use an ordinary X25519 handshake that fits in one Initial.
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(tls)
}

type H3Driver = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;

async fn serve_http3(peer: &H3Peer, probe: bool) -> io::Result<(SocketAddr, H3Driver)> {
    let (source, connection) = accept_http3_peer(peer).await?;
    let mut driver = driver(connection).await?;
    let request = driver
        .accept()
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer did not receive a request"))?;
    let (request, mut stream) = request.resolve_request().await.map_err(io::Error::other)?;
    let (response, body) = http3_response(&peer.host, &request, probe);
    let response = response.body(()).map_err(io::Error::other)?;
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    let data = bytes::Bytes::from_static(body);
    stream.send_data(data).await.map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)?;
    Ok((source, driver))
}

fn http3_response(
    host: &str,
    request: &http::Request<()>,
    probe: bool,
) -> (http::response::Builder, &'static [u8]) {
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().host(), Some(host));
    if probe {
        assert_eq!(request.uri().path(), PROBE_PATH);
        assert!(!request.headers().contains_key(http::header::RANGE));
        (
            http::Response::builder().status(http::StatusCode::OK),
            PROBE_BODY,
        )
    } else {
        range_response(request)
    }
}

async fn accept_http3_peer(peer: &H3Peer) -> io::Result<(SocketAddr, quinn::Connection)> {
    let connection = peer
        .endpoint
        .accept()
        .await
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer closed before accepting"))?
        .await
        .map_err(io::Error::other)?;
    let source = connection.remote_address();
    assert_eq!(source.ip(), NATIVE_ADDRESS);
    check_tls(peer, &connection)?;
    Ok((source, connection))
}

async fn serve_http3_flows(
    peer: &H3Peer,
    client_port: u16,
    probe: bool,
    done: &Notify,
) -> io::Result<(Option<SocketAddr>, SocketAddr)> {
    let probe_connection = if probe {
        Some(serve_http3(peer, true).await?)
    } else {
        None
    };
    let (source, _driver) = serve_http3(peer, false).await?;
    assert_ne!(source.port(), client_port, "QUIC bypassed the managed TUN");
    done.notified().await;
    Ok((probe_connection.map(|(source, _)| source), source))
}

pub(super) async fn exchange_http3(
    peer: &H3Peer,
    expected_datagrams: usize,
    probe: bool,
) -> io::Result<()> {
    let before = capture_counters()?;
    let endpoint = &peer.endpoint;
    let request = Request::new(peer)?;
    let result = timeout(DEADLINE, request.exchange(peer, probe)).await;
    endpoint.close(0u32.into(), b"");
    timeout(DEADLINE, endpoint.wait_idle()).await?;
    let ((probe_source, source), ()) = result??;
    check_initials(peer, source, probe_source, expected_datagrams, probe);
    let after = capture_counters()?;
    assert!(
        after[0] > before[0],
        "HTTP/3 phase bypassed the managed TUN"
    );
    assert_eq!(
        after[1], before[1],
        "HTTP/3 Direct egress was captured again"
    );
    Ok(())
}

fn endpoint(
    crypto: quinn::crypto::rustls::QuicServerConfig,
) -> io::Result<(quinn::Endpoint, InitialWitness)> {
    let socket = in_peer(|| std::net::UdpSocket::bind((PEER, 0)))?;
    let initial = InitialWitness::default();
    let socket = ObservedPeerSocket {
        inner: quinn::TokioRuntime.wrap_udp_socket(socket)?,
        initial: initial.clone(),
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(Arc::new(crypto))),
        Arc::new(socket),
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((endpoint, initial))
}
async fn driver(connection: quinn::Connection) -> io::Result<H3Driver> {
    h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(io::Error::other)
}
fn range_response(request: &http::Request<()>) -> (http::response::Builder, &'static [u8]) {
    assert_eq!(request.uri().path(), H3_PATH);
    assert_eq!(
        request.headers()[http::header::RANGE],
        format!("bytes=0-{H3_END}").as_str()
    );
    (
        http::Response::builder()
            .status(http::StatusCode::PARTIAL_CONTENT)
            .header(
                http::header::CONTENT_RANGE,
                format!("bytes 0-{H3_END}/{}", H3_BODY.len()),
            ),
        H3_BODY,
    )
}
fn check_tls(peer: &H3Peer, connection: &quinn::Connection) -> io::Result<()> {
    let tls = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| io::Error::other("managed HTTP/3 peer did not negotiate TLS"))?;
    let expected_sni = peer
        .host
        .parse::<Ipv4Addr>()
        .is_err()
        .then_some(peer.host.as_str());
    assert_eq!(tls.server_name.as_deref(), expected_sni);
    assert_eq!(tls.protocol.as_deref(), Some(b"h3".as_slice()));
    Ok(())
}
struct Request {
    target: SocketAddr,
    tls: rustls::ClientConfig,
    url: url::Url,
    client_port: u16,
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    sampling: BodySampling<'static>,
}
impl Request {
    fn new(peer: &H3Peer) -> io::Result<Self> {
        let endpoint = &peer.endpoint;
        let target = endpoint.local_addr()?;
        let tls = http3_client_tls(peer)?;
        let url = url::Url::parse(&format!("https://{}:{}{H3_PATH}", peer.host, target.port()))
            .map_err(io::Error::other)?;
        let client = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let client_port = client.local_addr()?.port();
        let socket = quinn::TokioRuntime.wrap_udp_socket(client)?;
        let sampling = BodySampling::Range {
            range: HttpByteRange::new(0, H3_END)?,
            prefix: Some(H3_BODY),
        };
        Ok(Self {
            target,
            tls,
            url,
            client_port,
            socket,
            sampling,
        })
    }
    async fn exchange(
        self,
        peer: &H3Peer,
        probe: bool,
    ) -> io::Result<((Option<SocketAddr>, SocketAddr), ())> {
        let done = Notify::new();
        tokio::try_join!(
            serve_http3_flows(peer, self.client_port, probe, &done),
            self.sample(&done)
        )
    }
    async fn sample(self, done: &Notify) -> io::Result<()> {
        let sample = sample_quic_socket(
            (self.socket, self.target),
            &self.url,
            &self.tls,
            QuicVersion::V1,
            self.sampling,
            |_| {},
        )
        .await?;
        done.notify_one();
        assert_eq!(sample.status, 206);
        assert_eq!(sample.body_bytes, Some(H3_BODY.len()));
        Ok::<(), io::Error>(())
    }
}
fn check_initials(
    peer: &H3Peer,
    source: SocketAddr,
    probe_source: Option<SocketAddr>,
    expected_datagrams: usize,
    probe: bool,
) {
    let initials = peer.initial.lock();
    assert_eq!(initials.len(), 1 + usize::from(probe));
    if let Some(probe_source) = probe_source {
        assert_ne!(
            probe_source, source,
            "probe and application shared one QUIC flow"
        );
        assert_eq!(
            initials.get(&probe_source).map(|first| first.observed),
            Some(2),
            "HTTP/3 peer did not see the probe Initial and its unchanged copy"
        );
    }
    assert_eq!(
        initials.get(&source).map(|first| first.observed),
        Some(expected_datagrams),
        "HTTP/3 peer did not see the expected number of byte-identical application Initial datagrams"
    );
}
