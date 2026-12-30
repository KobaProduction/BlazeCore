use super::*;
use crate::{config::wireguard::WireguardKey, ip_stack::wake::Wake};
use awgtun::amnezia::PaddingConfig;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

fn network_packet(result: TunnResult<'_>) -> Vec<u8> {
    match result {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("expected AWG network packet, received {other:?}"),
    }
}

fn protected_profile() -> Amnezia3Config {
    let mut profile = Amnezia3Config::wireguard_compatible();
    profile.paddings = PaddingConfig::new(12, 12, 12, 12).unwrap();
    profile.header_protection_key = Some([3; 32]);
    profile.random_trailers = true;
    profile
}

fn test_peer(public: PublicKey, profile: Amnezia3Config) -> Tunn {
    Tunn::new_with_amnezia3(
        StaticSecret::from([2; 32]),
        public,
        None,
        None,
        123,
        None,
        profile,
    )
    .unwrap()
}
fn challenge(peer: &mut Tunn, profile: &Amnezia3Config, address: IpAddr, limiter: &RateLimiter) {
    let mut scratch = [0; MAX_DATAGRAM];
    let mut init = network_packet(peer.format_handshake_initiation(&mut scratch, false));
    let mut response = [0; MAX_DATAGRAM];
    let classifier = PacketClassifier::from_config(profile);
    let cookie = classifier
        .verify_datagram(limiter, address, &mut init, &mut response, false)
        .expect_err("the first handshake does not know the cookie");
    let cookie = network_packet(cookie);
    assert!((76..awgtun::amnezia::AWG31_DEFAULT_UDP_WINDOW as usize).contains(&cookie.len()));
    assert!(matches!(
        peer.decapsulate(Some(address), &cookie, &mut scratch),
        TunnResult::Done
    ));
}
#[test]
fn protected_cookie_challenge_allows_a_retry_under_load() {
    let profile = protected_profile();
    let address = "127.0.0.1".parse().unwrap();
    let public = PublicKey::from(&StaticSecret::from([1; 32]));
    let limiter = RateLimiter::new(&public, 0);
    let mut peer = test_peer(public, profile.clone());
    challenge(&mut peer, &profile, address, &limiter);
    let classifier = PacketClassifier::from_config(&profile);
    let mut scratch = [0; MAX_DATAGRAM];
    let mut response = [0; MAX_DATAGRAM];
    let mut retry = network_packet(peer.format_handshake_initiation(&mut scratch, true));
    assert!(matches!(
        classifier.verify_datagram(&limiter, address, &mut retry, &mut response, false),
        Ok(Packet::HandshakeInit(_))
    ));
}

fn server(profile: Amnezia3Config) -> Device {
    let server_secret = [1; 32];
    let client_secret = StaticSecret::from([2; 32]);
    let client_public = PublicKey::from(&client_secret);
    let preshared_key = [4; 32];
    let peer = PeerSettings {
        meter: None,
        public_key: WireguardKey(*client_public.as_bytes()),
        preshared_key: Some(WireguardKey(preshared_key)),
        allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
        endpoint: None,
        keepalive: Some(25),
    };
    Device::new(profile, server_secret, vec![peer]).unwrap()
}
fn client(profile: Amnezia3Config) -> Tunn {
    let server_secret = [1; 32];
    let client_secret = StaticSecret::from([2; 32]);
    let preshared_key = [4; 32];
    Tunn::new_with_amnezia3(
        client_secret,
        PublicKey::from(&StaticSecret::from(server_secret)),
        Some(preshared_key),
        None,
        123,
        None,
        profile,
    )
    .unwrap()
}
fn outputs(wake: Wake, incoming: mpsc::Sender<crate::ip_stack::packet::PacketBuffer>) -> Outputs {
    let drops = Arc::default();
    let (factory, _, _) = super::super::io::Factory::new(
        Some("127.0.0.1:0".parse().unwrap()),
        None,
        Arc::clone(&drops),
        &crate::socket_util::EgressSockets::Standalone,
    )
    .unwrap();
    let (sender, _receiver) = factory.into_pair();
    let sink = IpSink {
        sender: incoming,
        wake: Some(wake),
        mtu: 1408,
        drops,
        budget: None,
    };
    Outputs { sender, sink }
}
struct Roaming {
    server: Device,
    client: Tunn,
    outputs: Outputs,
    original: SocketAddr,
    new_addr: SocketAddr,
}
impl Roaming {
    async fn deliver(&mut self, mut packet: Vec<u8>, from: SocketAddr, expected: SocketAddr) {
        let mut scratch = [0; MAX_DATAGRAM];
        self.server
            .receive(&mut packet, from, &mut scratch, &self.outputs)
            .await
            .unwrap();
        assert_eq!(self.server.sessions[0].endpoint, Some(expected));
    }
    async fn handshake(&mut self, original: &UdpSocket) -> Vec<u8> {
        let mut scratch = [0; MAX_DATAGRAM];
        let init = network_packet(self.client.format_handshake_initiation(&mut scratch, false));
        self.deliver(init.clone(), self.original, self.original)
            .await;
        let mut response = [0; MAX_DATAGRAM];
        let (len, source) = timeout(Duration::from_secs(2), original.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        let keepalive = network_packet(self.client.decapsulate(
            Some(source.ip()),
            &response[..len],
            &mut scratch,
        ));
        self.deliver(init, self.new_addr, self.original).await;
        keepalive
    }
    async fn reject_unauthenticated(&mut self, keepalive: &[u8]) {
        let mut forged = keepalive.to_vec();
        *forged.last_mut().unwrap() ^= 1;
        self.deliver(forged, self.new_addr, self.original).await;
        let data = self.payload(3);
        self.deliver(data, self.new_addr, self.original).await;
    }
    fn payload(&mut self, source: u8) -> Vec<u8> {
        let mut scratch = [0; MAX_DATAGRAM];
        network_packet(self.client.encapsulate(&inner_packet(source), &mut scratch))
    }
    async fn move_to_new_address(&mut self, keepalive: Vec<u8>) {
        self.deliver(keepalive.clone(), self.new_addr, self.new_addr)
            .await;
        self.deliver(keepalive, self.original, self.new_addr).await;
        let data = self.payload(2);
        self.deliver(data, self.new_addr, self.new_addr).await;
    }
}
fn inner_packet(source: u8) -> [u8; 20] {
    let mut inner = [0; 20];
    inner[0] = 0x45;
    inner[3] = 20;
    inner[12..16].copy_from_slice(&[10, 0, 0, source]);
    inner[16..20].copy_from_slice(&[10, 0, 0, 1]);
    inner
}

fn roaming_server(original: &UdpSocket, roaming: &UdpSocket, outputs: Outputs) -> Roaming {
    let profile = protected_profile();
    Roaming {
        server: server(profile.clone()),
        client: client(profile),
        outputs,
        original: original.local_addr().unwrap(),
        new_addr: roaming.local_addr().unwrap(),
    }
}
#[tokio::test]
async fn accepted_bytes_survive_a_closed_router_queue() {
    let original = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let roaming = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (wake, _reader) = Wake::new().unwrap();
    let (incoming, receiver) = mpsc::channel(1);
    let mut fixture = roaming_server(&original, &roaming, outputs(wake, incoming));
    let registry = Arc::new(crate::traffic::Registry::default());
    let meter = super::super::traffic::PeerMeter::new(registry.clone(), Default::default());
    fixture.server.sessions[0].meter = Some(meter);
    let keepalive = fixture.handshake(&original).await;
    fixture.reject_unauthenticated(&keepalive).await;
    let initial = registry.query(&Default::default());
    assert_eq!(initial.rows[0].metrics.uplink_bytes, 0);
    drop(receiver);
    check_last_packet(&mut fixture, &registry).await;
}

async fn check_last_packet(fixture: &mut Roaming, registry: &crate::traffic::Registry) {
    let mut data = fixture.payload(2);
    let mut scratch = [0; MAX_DATAGRAM];
    let error = fixture
        .server
        .receive(&mut data, fixture.original, &mut scratch, &fixture.outputs)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    for _ in 0..2 {
        let page = registry.query(&Default::default());
        assert_eq!(
            page.rows[0].metrics.uplink_bytes,
            inner_packet(2).len() as u64
        );
    }
}

#[tokio::test]
async fn direct_roaming_requires_authentication_and_allowed_source() {
    let original = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let roaming = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (wake, _wake_reader) = Wake::new().unwrap();
    let (incoming, mut delivered) = mpsc::channel(1);
    let mut fixture = roaming_server(&original, &roaming, outputs(wake, incoming));
    assert_eq!(
        fixture.server.sessions[0].tunnel.persistent_keepalive(),
        Some(25)
    );
    let keepalive = fixture.handshake(&original).await;
    fixture.reject_unauthenticated(&keepalive).await;
    assert!(delivered.try_recv().is_err());
    fixture.move_to_new_address(keepalive).await;
    assert_eq!(&*delivered.try_recv().unwrap(), &inner_packet(2));
}
