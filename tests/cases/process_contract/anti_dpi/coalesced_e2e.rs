use std::{net::SocketAddr, sync::Arc, time::Duration};

use blazecore_test_support::socks5::Socks5UdpAssociation;
use bytes::{Bytes, BytesMut};
use quinn_proto::{FixedLengthConnectionIdParser, PartialDecode};
use serde_json::json;
use tokio::{net::UdpSocket, time::timeout};
use tokio_util::sync::CancellationToken;

use super::{PROTECTED, Process, quic_relay::bridge_socks_observed, replace_config};

const TIMEOUT: Duration = Duration::from_secs(8);
const TICKET_READY: &[u8] = b"session ticket ready";
const EARLY: &[u8] = b"read-only early data";
const REPLY: &[u8] = b"accepted early data";

fn endpoint(server: Option<quinn::ServerConfig>) -> quinn::Endpoint {
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(false);
    quinn::Endpoint::new(
        config,
        server,
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

fn endpoints() -> (quinn::Endpoint, quinn::Endpoint, quinn::ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec![PROTECTED.into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server =
        quinn::ServerConfig::with_single_cert(vec![certificate.clone()], key.into()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut client = early_client(roots);

    let mut transport = quinn::TransportConfig::default();
    transport
        .datagram_receive_buffer_size(Some(4096))
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    let transport = Arc::new(transport);
    client.transport_config(Arc::clone(&transport));
    server.transport_config(transport);
    (endpoint(None), endpoint(Some(server)), client)
}

fn early_client(roots: rustls::RootCertStore) -> quinn::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.enable_early_data = true;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.version(1);
    client.token_store(Arc::new(quinn_proto::NoneTokenStore));
    client
}

async fn warm_ticket(
    client: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    config: quinn::ClientConfig,
) {
    let receive = receive_ticket(client, origin, config);
    let serve = async {
        let connection = origin.accept().await.unwrap().await.unwrap();
        // The post-handshake stream follows issuance of the TLS session ticket.
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(TICKET_READY).await.unwrap();
        stream.finish().unwrap();
        connection
    };
    timeout(TIMEOUT, async { tokio::join!(receive, serve) })
        .await
        .expect("the local Quinn session did not warm a resumption ticket");
}

async fn resume(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    bridge: SocketAddr,
) -> quinn::Connection {
    let (connection, accepted) = endpoint
        .connect_with(config, bridge, PROTECTED)
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("the client did not retain the prior session ticket"));
    // Queue the one-shot DATAGRAM before yielding to the client driver.
    connection.send_datagram(Bytes::from_static(EARLY)).unwrap();
    assert!(accepted.await, "the origin did not accept 0-RTT");
    assert_eq!(connection.read_datagram().await.unwrap().as_ref(), REPLY);
    connection
}

async fn serve_early_data(origin: &quinn::Endpoint, relay: SocketAddr) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    assert_eq!(connection.remote_address(), relay);
    assert_eq!(connection.read_datagram().await.unwrap().as_ref(), EARLY);
    connection.send_datagram(Bytes::from_static(REPLY)).unwrap();
    assert!(
        timeout(Duration::from_millis(150), connection.read_datagram())
            .await
            .is_err(),
        "the origin received another application datagram"
    );
}

async fn observe_native(
    socket: &UdpSocket,
    origin: SocketAddr,
    done: &CancellationToken,
) -> (Vec<u8>, usize) {
    let mut first = None;
    let mut native_peer = None;
    let mut first_arrivals = 0;
    let mut datagram = [0; 4096];
    loop {
        let Some((length, source)) = next_datagram(socket, done, &mut datagram).await else {
            return (first.unwrap(), first_arrivals);
        };
        let packet = &datagram[..length];
        let destination = if source == origin {
            native_peer.expect("expected outbound traffic before the origin reply")
        } else {
            first_arrivals += record_packet(source, packet, &mut native_peer, &mut first);
            origin
        };
        assert_eq!(socket.send_to(packet, destination).await.unwrap(), length);
    }
}

fn assert_coalesced_v1_initial(packet: &[u8]) {
    assert!(matches!(packet, [first, 0, 0, 0, 1, ..] if first & 0xf0 == 0xc0));
    let cid = FixedLengthConnectionIdParser::new(0);
    let (initial, tail) = PartialDecode::new(BytesMut::from(packet), &cid, &[1], false).unwrap();
    let tail = tail.expect("the Initial did not share its datagram with 0-RTT");
    assert!(matches!(tail.as_ref(), [first, 0, 0, 0, 1, ..] if first & 0xf0 == 0xd0));
    let (early, remaining) = PartialDecode::new(tail, &cid, &[1], false).unwrap();
    assert!(remaining.is_none());
    assert_eq!(initial.dst_cid(), early.dst_cid());
}

#[tokio::test(flavor = "current_thread")]
async fn anti_dpi_coalesced_v1_initial_delivers_accepted_early_data_once_over_socks() {
    let (client, origin, config) = endpoints();
    warm_ticket(&client, &origin, config.clone()).await;

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let bridge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, _proxy, _dir) = proxy_for_relay(relay_addr).await;
    let mut source_packet = None;
    let done = CancellationToken::new();
    let path = Relay::new(&bridge, &relay, &done, &mut source_packet);
    let (native_packet, native_arrivals) = timeout(
        TIMEOUT,
        exchange(&client, &origin, config, proxy_addr, path),
    )
    .await
    .expect("the local 0-RTT exchange through SOCKS did not complete");
    let source_packet = source_packet.expect("the SOCKS bridge did not observe a client datagram");
    assert_coalesced_v1_initial(&source_packet);
    assert_eq!(native_packet, source_packet);
    assert_eq!(native_arrivals, 1);
}

async fn receive_ticket(
    client: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    config: quinn::ClientConfig,
) {
    let connection = client
        .connect_with(config, origin.local_addr().unwrap(), PROTECTED)
        .unwrap()
        .await
        .unwrap();
    let mut stream = connection.accept_uni().await.unwrap();
    assert_eq!(
        stream.read_to_end(TICKET_READY.len()).await.unwrap(),
        TICKET_READY
    );
}

fn record_packet(
    source: std::net::SocketAddr,
    packet: &[u8],
    native_peer: &mut Option<SocketAddr>,
    first: &mut Option<Vec<u8>>,
) -> usize {
    assert!(source.ip().is_loopback());
    assert_eq!(*native_peer.get_or_insert(source), source);
    let first_packet = first.get_or_insert_with(|| packet.to_vec());
    usize::from(first_packet.as_slice() == packet)
}

fn relay_config(
    proxy_addr: std::net::SocketAddr,
    relay_addr: std::net::SocketAddr,
) -> serde_json::Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat", "repeat_copies": 2},
        }}},
        {
            "address": proxy_addr, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "udp"}, {"destination_port": [relay_addr.port()]}]},
                 "client_chain": "direct", "anti_dpi": "repeat"},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

async fn proxy_for_relay(
    relay_addr: std::net::SocketAddr,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let stand = relay_config(proxy_addr, relay_addr);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.json");
    replace_config(&path, &stand);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (proxy_addr, proxy, directory)
}

async fn exchange(
    client: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    config: quinn::ClientConfig,
    proxy_addr: std::net::SocketAddr,
    path: Relay<'_>,
) -> (Vec<u8>, usize) {
    let bridge = path.bridge;
    let socks = Socks5UdpAssociation::connect("127.0.0.1", proxy_addr.port())
        .await
        .unwrap();
    tokio::join!(
        resume_exchange(client, origin, config, bridge, (path.done, path.relay_addr)),
        bridge_socks_observed(
            (bridge, client.local_addr().unwrap()),
            &socks,
            path.relay_addr,
            path.done,
            |packet| {
                path.source_packet.get_or_insert_with(|| packet.to_vec());
            }
        ),
        observe_native(path.relay, origin.local_addr().unwrap(), path.done),
    )
    .2
}

struct Relay<'a> {
    bridge: &'a UdpSocket,
    relay: &'a UdpSocket,
    relay_addr: SocketAddr,
    done: &'a CancellationToken,
    source_packet: &'a mut Option<Vec<u8>>,
}

async fn resume_exchange(
    client: &quinn::Endpoint,
    origin: &quinn::Endpoint,
    config: quinn::ClientConfig,
    bridge: &UdpSocket,
    path: (&CancellationToken, SocketAddr),
) {
    let (done, relay_addr) = path;
    // Keep the client connection alive while the origin waits for any extra data.
    let (_client_connection, ()) = tokio::join!(
        resume(client, config, bridge.local_addr().unwrap()),
        serve_early_data(origin, relay_addr),
    );
    done.cancel();
}

impl<'a> Relay<'a> {
    fn new(
        bridge: &'a UdpSocket,
        relay: &'a UdpSocket,
        done: &'a CancellationToken,
        source_packet: &'a mut Option<Vec<u8>>,
    ) -> Self {
        let relay_addr = relay.local_addr().unwrap();
        Self {
            bridge,
            relay,
            relay_addr,
            done,
            source_packet,
        }
    }
}

async fn next_datagram(
    socket: &UdpSocket,
    done: &CancellationToken,
    datagram: &mut [u8],
) -> Option<(usize, SocketAddr)> {
    tokio::select! {
        biased;
        _ = done.cancelled() => None,
        received = socket.recv_from(datagram) => Some(received.unwrap()),
    }
}
