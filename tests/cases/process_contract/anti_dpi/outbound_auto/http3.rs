use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use blazecore::anti_dpi_probe::{
    HttpProbeOptions, SingleProbeRequest, Transport, probe_with_options,
};
use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, sync::Notify, task::JoinSet, time::timeout};

use super::super::{ORDINARY, PROTECTED, Process, http3::origin_with_name, replace_config};
use super::HAS_NETWORK_OBSERVER;

const PROBE_PATH: &str = "/probe";
const USER_PATH: &str = "/app";
const PROBE_BODY: &[u8] = b"verified origin";
const USER_BODY: &[u8] = b"application response";

pub(super) fn config(proxy: SocketAddr, gateway: &str, ca: &str) -> Value {
    json!([
        {"pem": "probe-ca", "data": ca},
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat"},
        }}},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "rules": http3_rules(gateway),
        },
    ])
}

async fn request(proxy: SocketAddr, authority: &str, ca: &str) {
    let url = format!("https://{authority}{USER_PATH}");
    let request = SingleProbeRequest {
        target: &url,
        socks: proxy,
        transport: Transport::Http3,
        get_body: true,
        ca_pem: Some(ca.as_bytes()),
    };
    let options = HttpProbeOptions {
        timeout: Duration::from_secs(8),
        expected_body_prefix: Some(USER_BODY),
    };
    let report = probe_with_options(request, options).await.unwrap();
    assert!(report.sample.reachable(), "{report:?}");
    assert_eq!(report.sample.status, Some(200));
    assert_eq!(report.sample.body_bytes, Some(USER_BODY.len()));
}

async fn serve_request(
    endpoint: &quinn::Endpoint,
    authority: &str,
    name: Option<&str>,
    path: &str,
    body: &'static [u8],
) -> h3::server::Connection<h3_quinn::Connection, bytes::Bytes> {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    serve_connection(connection, authority, name, path, body).await
}

pub(super) async fn serve_connection(
    connection: quinn::Connection,
    authority: &str,
    name: Option<&str>,
    path: &str,
    body: &'static [u8],
) -> h3::server::Connection<h3_quinn::Connection, bytes::Bytes> {
    assert_sni(&connection, name);
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut stream) = request.resolve_request().await.unwrap();
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(request.uri().path(), path);
    stream.send_response(http::Response::new(())).await.unwrap();
    stream
        .send_data(bytes::Bytes::from_static(body))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    driver
}

fn assert_sni(connection: &quinn::Connection, name: Option<&str>) {
    let handshake = connection
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(handshake.server_name.as_deref(), name);
}

pub(super) async fn initial_for_name(name: &str) -> Vec<u8> {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut client = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let crypto = initial_crypto();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let _connecting = client.connect(sink.local_addr().unwrap(), name).unwrap();
    let mut packet = vec![0; 2048];
    let count = timeout(Duration::from_secs(3), sink.recv(&mut packet))
        .await
        .unwrap()
        .unwrap();
    packet.truncate(count);
    client.close(0u32.into(), b"");
    assert!(initial_source_id(&packet).is_some());
    packet
}

fn initial_crypto() -> quinn::crypto::rustls::QuicClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols.push(b"h3".to_vec());
    quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap()
}

async fn assert_rejected_names(proxy: SocketAddr, gateway: &UdpSocket, name: &str) {
    let literal = gateway.local_addr().unwrap();
    let exact = || SocksDestination::Hostname(name.to_owned(), literal.port());
    let [initial, wrong_sni, no_sni] = initial_packets(name).await;
    let wrong = SocksDestination::Hostname(ORDINARY.into(), literal.port());
    let cases = [
        (
            SocksDestination::Ip(literal),
            &initial,
            "missing logical name",
        ),
        (wrong, &initial, "wrong logical name"),
        (exact(), &wrong_sni, "mismatched visible name"),
        (exact(), &no_sni, "missing visible name"),
    ];
    for (destination, packet, case) in cases {
        reject_name(proxy, gateway, destination, packet, case).await;
    }
}

struct Peer {
    upstream: Arc<UdpSocket>,
    replied: Arc<AtomicBool>,
    client_id: Vec<u8>,
    dropped: HashSet<Vec<u8>>,
    recovered: bool,
}

impl Peer {
    async fn start(
        target: SocketAddr,
        front: &Arc<UdpSocket>,
        client: SocketAddr,
        client_id: &[u8],
        replies: &mut JoinSet<()>,
    ) -> Self {
        let upstream = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        upstream.connect(target).await.unwrap();
        let replied = Arc::new(AtomicBool::new(false));
        replies.spawn(forward_replies(
            upstream.clone(),
            front.clone(),
            client,
            replied.clone(),
        ));
        Self {
            upstream,
            replied,
            client_id: client_id.to_vec(),
            dropped: HashSet::new(),
            recovered: false,
        }
    }

    async fn forward(&mut self, packet: &[u8], initial: bool, recovered: &AtomicUsize) {
        if !self.replied.load(Ordering::Acquire) {
            if !initial {
                return;
            }
            assert!(
                self.dropped.len() < 32,
                "too many distinct Initials from one local peer"
            );
            if self.dropped.insert(packet.to_vec()) {
                return;
            }
            if !self.recovered {
                self.recovered = true;
                recovered.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.upstream.send(packet).await.unwrap();
    }
}

fn initial_source_id(packet: &[u8]) -> Option<&[u8]> {
    // Protection leaves the QUIC v1 packet type, version, and connection IDs visible.
    let [first, 0, 0, 0, 1, destination_len, rest @ ..] = packet else {
        return None;
    };
    if first & 0xf0 != 0xc0 || packet.len() < 1200 {
        return None;
    }
    let (&source_len, source) = rest.get(usize::from(*destination_len)..)?.split_first()?;
    source.get(..usize::from(source_len))
}

async fn forward_replies(
    upstream: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client: SocketAddr,
    replied: Arc<AtomicBool>,
) {
    let mut buffer = [0; 4096];
    loop {
        let length = upstream.recv(&mut buffer).await.unwrap();
        replied.store(true, Ordering::Release);
        match front.send_to(&buffer[..length], client).await {
            Ok(sent) => assert_eq!(sent, length),
            // Winsock may report a late ICMP reply after the caller has closed.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("forwarding local HTTP/3 reply failed: {error}"),
        }
    }
}

async fn relay(
    front: UdpSocket,
    origin: SocketAddr,
    expected_connections: usize,
    recovered: &AtomicUsize,
) {
    let mut state = relay_peers(front, origin, expected_connections);
    let mut buffer = [0; 4096];
    loop {
        tokio::select! {
            received = state.front.recv_from(&mut buffer) => {
                let Some((length, client)) = receive_client(received) else { continue };
                assert!(client.ip().is_loopback());
                let packet = &buffer[..length];
                state.forward(client, packet, recovered).await;
            }
            result = state.replies.join_next(), if !state.replies.is_empty() => {
                panic!("local reply relay ended unexpectedly: {result:?}");
            }
        }
    }
}

#[tokio::test]
async fn trusted_http3_response_selects_the_profile_for_new_socks_associations() {
    check_http3_auto(None).await;
}

#[tokio::test]
async fn named_http3_requires_the_logical_destination_and_visible_tls_name() {
    check_http3_auto(Some(PROTECTED)).await;
}

async fn check_http3_auto(name: Option<&str>) {
    let host = name.unwrap_or("127.0.0.1");
    let (origin, ca) = origin_with_name(Ipv4Addr::LOCALHOST.into(), host, |_| {});
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let authority = format!("{host}:{}", gateway.local_addr().unwrap().port());
    let (proxy, _core, _directory, _dns) = start_proxy(&authority, &ca, name).await;
    if let Some(name) = name {
        assert_rejected_names(proxy, &gateway, name).await;
    }
    run_auto_case((origin, ca), gateway, proxy, name, authority).await;
}

async fn run_auto_case(
    (origin, ca): (quinn::Endpoint, String),
    gateway: UdpSocket,
    proxy: SocketAddr,
    name: Option<&str>,
    authority: String,
) {
    let recovered = AtomicUsize::new(0);

    let expected_connections = if HAS_NETWORK_OBSERVER { 3 } else { 4 };
    timeout(Duration::from_secs(17), async {
        tokio::select! {
            _ = relay(gateway, origin.local_addr().unwrap(), expected_connections, &recovered) => unreachable!(),
            () = exchange(&origin,proxy,name,&authority,&ca) => {}
        }
    })
    .await
    .expect("HTTP/3 selection and two application associations did not finish");
    assert_eq!(
        recovered.load(Ordering::Relaxed),
        expected_connections,
        "each QUIC connection must survive loss of its first Initial"
    );
}

async fn start_proxy(
    authority: &str,
    ca: &str,
    name: Option<&str>,
) -> (SocketAddr, Process, tempfile::TempDir, UdpSocket) {
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut config = config(proxy, authority, ca);
    if let Some(name) = name {
        config[2]["dns"] = json!({
            "servers": format!("udp://{}", dns.local_addr().unwrap()),
            "hosts": {(name): "127.0.0.1", (ORDINARY): "127.0.0.1"},
        });
    }
    replace_config(&path, &config);
    drop(reservation);
    let mut core = Process::start(&path, &["--no-reload"]);
    core.wait_for("Servers ready").await;
    (proxy, core, directory, dns)
}

fn http3_rules(gateway: &str) -> Value {
    json!([
        {
            "conditions": {"network": "udp"},
            "anti_dpi_auto": {
                "target": format!("https://{gateway}{PROBE_PATH}"),
                "transport": "http3",
                "profiles": ["repeat"],
                "ca_pem": "probe-ca",
            },
        },
        "block-all",
    ])
}

async fn reject_name(
    proxy: SocketAddr,
    gateway: &UdpSocket,
    destination: SocksDestination,
    packet: &[u8],
    case: &str,
) {
    // Keep the control connection and gateway monitor alive past startup peeking.
    let deny_window = FIRST_DATAGRAM_PEEK.timeout + Duration::from_millis(500);
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let mut observed = [0; 2048];
    tokio::select! {
        biased;
        _received = gateway.recv_from(&mut observed) => {
            panic!("{case} opened an outbound probe or user flow: {_received:?}");
        }
        _result = association.send_to_with_timeout(destination, packet, deny_window) => {
            assert_eq!(_result.expect_err(case).kind(), io::ErrorKind::TimedOut, "{case}");
        }
    }
}

struct Peers {
    front: Arc<UdpSocket>,
    origin: SocketAddr,
    expected_connections: usize,
    peers: HashMap<SocketAddr, Peer>,
    replies: JoinSet<()>,
}
impl Peers {
    async fn forward(&mut self, client: SocketAddr, packet: &[u8], recovered: &AtomicUsize) {
        let id = initial_source_id(packet);
        self.expire(client, id);
        let peer = match self.peers.entry(client) {
            Entry::Occupied(peer) => peer.into_mut(),
            Entry::Vacant(slot) => {
                let Some(id) = id else { return };
                assert!(
                    self.replies.len() < self.expected_connections,
                    "more than {} QUIC connections opened sockets",
                    self.expected_connections
                );
                slot.insert(
                    Peer::start(self.origin, &self.front, client, id, &mut self.replies).await,
                )
            }
        };

        peer.forward(packet, id.is_some(), recovered).await;
    }
}

async fn serve_associations(
    origin: &quinn::Endpoint,
    authority: &str,
    name: Option<&str>,
    done: &Notify,
) {
    let _probe = serve_request(origin, authority, name, PROBE_PATH, PROBE_BODY).await;
    let _first = serve_request(origin, authority, name, USER_PATH, USER_BODY).await;
    let _second_probe = if HAS_NETWORK_OBSERVER {
        None
    } else {
        Some(serve_request(origin, authority, name, PROBE_PATH, PROBE_BODY).await)
    };
    let _second = serve_request(origin, authority, name, USER_PATH, USER_BODY).await;
    // Keep the HTTP/3 drivers alive until the clients finish reading.
    done.notified().await;
}

impl Peers {
    fn expire(&mut self, client: SocketAddr, id: Option<&[u8]>) {
        if let Some(id) = id
            && self
                .peers
                .get(&client)
                .is_some_and(|peer: &Peer| peer.client_id.as_slice() != id)
        {
            self.peers.remove(&client);
        }
    }
}

fn relay_peers(front: UdpSocket, origin: SocketAddr, expected_connections: usize) -> Peers {
    let front = Arc::new(front);
    let peers = HashMap::new();
    let replies = JoinSet::new();
    Peers {
        front,
        origin,
        expected_connections,
        peers,
        replies,
    }
}

async fn initial_packets(name: &str) -> [Vec<u8>; 3] {
    [
        initial_for_name(name).await,
        initial_for_name(ORDINARY).await,
        initial_for_name("127.0.0.1").await,
    ]
}

async fn exchange(
    origin: &quinn::Endpoint,
    proxy: SocketAddr,
    name: Option<&str>,
    authority: &str,
    ca: &str,
) {
    let done = Notify::new();
    tokio::join!(
        async {
            request(proxy, authority, ca).await;
            request(proxy, authority, ca).await;
            done.notify_one();
        },
        serve_associations(origin, authority, name, &done),
    );
}

fn receive_client(received: io::Result<(usize, SocketAddr)>) -> Option<(usize, SocketAddr)> {
    match received {
        Ok(packet) => Some(packet),
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => None,
        Err(error) => panic!("receiving local HTTP/3 packet failed: {error}"),
    }
}
