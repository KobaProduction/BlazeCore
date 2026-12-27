use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    Frame, Initial, RepeatInitial, RepeatProgress, RetryOriginal, connection_id, length, read_frame,
};

const HOST: &str = "quic.test";
const WARMED: &[u8] = b"session ticket ready";
const EARLY_DATA: &[u8] = b"idempotent early payload";

fn endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(false);
    config
}

fn loopback_endpoint(server: Option<quinn::ServerConfig>) -> quinn::Endpoint {
    quinn::Endpoint::new(
        endpoint_config(),
        server,
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

fn client_config(
    certificate: rustls::pki_types::CertificateDer<'static>,
    group: rustls::NamedGroup,
) -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|supported| supported.name() == group);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.enable_early_data = true;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    transport(config)
}
fn transport(mut config: quinn::ClientConfig) -> quinn::ClientConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    config.version(1);
    config.transport_config(Arc::new(transport));
    config.token_store(Arc::new(quinn_proto::NoneTokenStore));
    config
}

async fn warm_ticket(origin: &quinn::Endpoint, config: quinn::ClientConfig) {
    let client = loopback_endpoint(None);
    let address = origin.local_addr().unwrap();
    let receive = async {
        let connection = client
            .connect_with(config, address, HOST)
            .unwrap()
            .await
            .unwrap();
        let mut stream = connection.accept_uni().await.unwrap();
        assert_eq!(stream.read_to_end(WARMED.len()).await.unwrap(), WARMED);
    };
    let serve = warm_server(origin);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(receive, serve)
    })
    .await
    .expect("the local Quinn session did not warm a resumption ticket");
}
async fn warm_server(origin: &quinn::Endpoint) -> quinn::Connection {
    let connection = origin.accept().await.unwrap().await.unwrap();
    // The server can send this stream after processing Finished and issuing the session ticket.
    let mut stream = connection.open_uni().await.unwrap();
    stream.write_all(WARMED).await.unwrap();
    stream.finish().unwrap();
    connection
}
#[tokio::test]
async fn resumed_v1_initial_with_early_data_retains_retry_identity_without_copying() {
    let (server, config) = configs(rustls::NamedGroup::X25519);
    let origin = loopback_endpoint(Some(server));
    warm_ticket(&origin, config.clone()).await;

    let datagram = resumed(&origin, config);
    let initial = Initial::parse(&datagram).expect("first resumed packet was not a v1 Initial");
    assert!(initial.token.is_empty());
    assert!(matches!(
        &datagram[initial.packet.len()..],
        [first, 0, 0, 0, 1, ..] if first & 0xf0 == 0xd0
    ));
    assert!(matches!(
        RepeatInitial::start(&datagram),
        Some(RepeatProgress::Complete { repeat: false })
    ));
    let original = RetryOriginal::from_cold_initial(&datagram)
        .expect("a tokenless Initial coalesced with 0-RTT must retain Retry correlation");
    assert!(original.matches_cold_initial(&datagram));
}
fn resumed(origin: &quinn::Endpoint, config: quinn::ClientConfig) -> Vec<u8> {
    // Queue a legal early application stream before the resumed connection can emit its Initial.
    let mut endpoint = quinn_proto::Endpoint::new(Arc::new(endpoint_config()), None, false, None);
    let now = std::time::Instant::now();
    let (_, mut client) = endpoint
        .connect(now, config, origin.local_addr().unwrap(), HOST)
        .unwrap();
    assert!(client.has_0rtt(), "Quinn did not resume the warmed session");
    let stream = client.streams().open(quinn_proto::Dir::Uni).unwrap();
    let mut send = client.send_stream(stream);
    assert_eq!(send.write(EARLY_DATA).unwrap(), EARLY_DATA.len());
    send.finish().unwrap();
    let mut datagram = Vec::new();
    let transmit = client.poll_transmit(now, 1, &mut datagram).unwrap();
    assert_eq!(datagram.len(), transmit.size);
    assert!(transmit.segment_size.is_none());
    datagram
}
fn configs(group: rustls::NamedGroup) -> (quinn::ServerConfig, quinn::ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server =
        quinn::ServerConfig::with_single_cert(vec![certificate.clone()], key.into()).unwrap();
    (server, client_config(certificate, group))
}
fn transmit(connection: &mut quinn_proto::Connection, now: Instant) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let transmit = connection.poll_transmit(now, 1, &mut bytes)?;
    assert_eq!(bytes.len(), transmit.size);
    assert!(transmit.segment_size.is_none());
    Some(bytes)
}

fn deliver(
    endpoint: &mut quinn_proto::Endpoint,
    connection: &mut quinn_proto::Connection,
    now: Instant,
    sender: SocketAddr,
    packet: &[u8],
) {
    let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, event)) =
        endpoint.handle(now, sender, None, None, packet.into(), &mut Vec::new())
    else {
        panic!("the QUIC fixture packet must reach the existing connection");
    };
    connection.handle_event(event);
}

fn first_handshake_packet(datagram: &[u8]) -> Option<&[u8]> {
    let bytes = Initial::parse_packet(datagram)
        .map_or(datagram, |initial| &datagram[initial.packet.len()..]);
    let (&[flags, 0, 0, 0, 1], rest) = bytes.split_at_checked(5)? else {
        return None;
    };
    if flags & 0xf0 != 0xe0 {
        return None;
    }
    let (_, rest) = connection_id(rest)?;
    let (_, mut rest) = connection_id(rest)?;
    let packet_length = length(&mut rest)?;
    bytes.get(..bytes.len() - rest.len() + packet_length)
}

fn ack_only_initial(mut frames: &[u8]) -> Option<()> {
    let mut ack = false;
    while !frames.is_empty() {
        match read_frame(&mut frames, true)? {
            Frame::Ack => ack = true,
            Frame::Padding => {}
            _ => return None,
        }
    }
    ack.then_some(())
}

fn fragmented_hello(initial: &[u8]) -> Box<RepeatInitial> {
    let Some(RepeatProgress::Incomplete {
        hello,
        repeat: true,
    }) = RepeatInitial::start(initial)
    else {
        panic!("the first protected Initial must contain part of the ClientHello");
    };
    hello
}

#[test]
fn ack_only_server_initial_keeps_fragmented_hello_in_its_original_key_epoch() {
    let mut fixture = Fixture::new();
    let first = transmit(&mut fixture.client, fixture.now).unwrap();
    let mut pending = fragmented_hello(&first);
    let mut server = fixture.accept(&first);
    let ack_wire =
        transmit(&mut server, fixture.now).expect("Quinn did not acknowledge the first fragment");
    let unauthenticated = observe(&first, &ack_wire, &mut pending);
    let remainder = fixture.remainder(&ack_wire);
    verify(&first, &ack_wire, &remainder, unauthenticated, pending);
    let handshake = fixture.handshake(&mut server, &remainder);
    let updated = Initial::parse(&remainder).unwrap();
    assert_coalesced_handshake(&first, &ack_wire, &remainder, &handshake, &updated);
}

use quinn_proto::{Connection, Endpoint};
struct Fixture {
    client_endpoint: Endpoint,
    server_endpoint: Endpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    client: Connection,
    now: Instant,
}
impl Fixture {
    fn new() -> Self {
        let (server, config) = configs(rustls::NamedGroup::X25519MLKEM768);
        let server_endpoint = Self::endpoint(Some(server));
        let mut client_endpoint = Self::endpoint(None);
        let server_addr = "127.0.0.1:4433".parse().unwrap();
        let client_addr = "127.0.0.1:4434".parse().unwrap();
        let now = Instant::now();
        let (_, client) = client_endpoint
            .connect(now, config, server_addr, HOST)
            .unwrap();
        Self {
            client_endpoint,
            server_endpoint,
            client_addr,
            server_addr,
            client,
            now,
        }
    }
    fn endpoint(server: Option<quinn::ServerConfig>) -> Endpoint {
        Endpoint::new(
            Arc::new(endpoint_config()),
            server.map(Arc::new),
            false,
            None,
        )
    }
    fn accept(&mut self, first: &[u8]) -> Connection {
        let now = self.now;
        let mut buffer = Vec::new();
        let Some(quinn_proto::DatagramEvent::NewConnection(incoming)) = self
            .server_endpoint
            .handle(now, self.client_addr, None, None, first.into(), &mut buffer)
        else {
            panic!("the owned server must see the first client fragment");
        };
        let (_, server) = self
            .server_endpoint
            .accept(incoming, now, &mut buffer, None)
            .unwrap();
        server
    }
    fn remainder(&mut self, ack: &[u8]) -> Vec<u8> {
        self.now += Duration::from_millis(5);
        deliver(
            &mut self.client_endpoint,
            &mut self.client,
            self.now,
            self.server_addr,
            ack,
        );
        transmit(&mut self.client, self.now).unwrap()
    }
    fn handshake(&mut self, server: &mut Connection, remainder: &[u8]) -> Vec<u8> {
        self.now += Duration::from_millis(5);
        deliver(
            &mut self.server_endpoint,
            server,
            self.now,
            self.client_addr,
            remainder,
        );
        capture_client_handshake(
            &mut self.client_endpoint,
            &mut self.client,
            server,
            self.now,
            self.server_addr,
        )
    }
}
fn check_ack(initial: &Initial<'_>, ack_wire: &[u8]) {
    assert!(ack_wire.len() < 1200, "expected a short ACK-only Initial");
    let ack = Initial::parse_packet(ack_wire).unwrap();
    assert_eq!(ack.packet.len(), ack_wire.len());
    assert_eq!(ack.destination_id, initial.source_id);
    assert_ne!(ack.source_id, initial.destination_id);
    assert!(
        ack.decrypt_from_peer(
            initial.destination_id,
            rustls::Side::Client,
            ack_only_initial
        )
        .is_some()
    );
}
fn observe(first: &[u8], ack_wire: &[u8], pending: &mut RepeatInitial) -> Box<RepeatInitial> {
    check_ack(&Initial::parse(first).unwrap(), ack_wire);
    let ack = Initial::parse_packet(ack_wire).unwrap();
    let mut unauthenticated = fragmented_hello(first);
    let mut bad_ack = ack_wire.to_vec();
    *bad_ack.last_mut().unwrap() ^= 1;
    unauthenticated.observe_server_initial(&bad_ack);
    assert!(unauthenticated.server_source_id.is_none());
    pending.observe_server_initial(ack_wire);
    assert_eq!(pending.server_source_id.as_deref(), Some(ack.source_id));
    unauthenticated
}
fn verify(
    first: &[u8],
    ack_wire: &[u8],
    remainder: &[u8],
    unauthenticated: Box<RepeatInitial>,
    pending: Box<RepeatInitial>,
) {
    let initial = Initial::parse(first).unwrap();
    let ack = Initial::parse_packet(ack_wire).unwrap();
    let updated = Initial::parse(remainder).unwrap();
    assert_eq!(updated.destination_id, ack.source_id);
    assert_eq!(updated.source_id, initial.source_id);
    assert!(updated.decrypt(|_| Some(())).is_none());
    assert!(unauthenticated.observe(remainder).is_none());
    assert!(matches!(
        pending.observe(remainder),
        Some(RepeatProgress::Complete { repeat: true })
    ));
}

fn assert_coalesced_handshake(
    first: &[u8],
    ack_wire: &[u8],
    remainder: &[u8],
    handshake: &[u8],
    updated: &Initial<'_>,
) {
    let (destination_id, rest) = connection_id(&handshake[5..]).unwrap();
    let (source_id, _) = connection_id(rest).unwrap();
    assert_eq!(destination_id, updated.destination_id);
    assert_eq!(source_id, updated.source_id);

    // Both protected packets are from the same Quinn client; the test composes the datagram.
    let coalesced = [remainder, handshake].concat();
    let mut pending = fragmented_hello(first);
    pending.observe_server_initial(ack_wire);
    assert!(matches!(
        pending.observe(&coalesced),
        Some(RepeatProgress::Complete { repeat: false })
    ));
}

fn capture_client_handshake(
    client_endpoint: &mut quinn_proto::Endpoint,
    client: &mut quinn_proto::Connection,
    server: &mut quinn_proto::Connection,
    now: Instant,
    server_addr: SocketAddr,
) -> Vec<u8> {
    for step in 0..8 {
        let next = now + Duration::from_millis(step * 5);
        if let Some(packet) = transmit(server, next) {
            deliver(client_endpoint, client, next, server_addr, &packet);
        }
    }
    let now = now + Duration::from_millis(40);
    (0..8)
        .find_map(|step| {
            let packet = transmit(client, now + Duration::from_millis(step))?;
            first_handshake_packet(&packet).map(<[u8]>::to_vec)
        })
        .expect("the owned client did not transmit a protected Handshake")
}
