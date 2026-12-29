//! End-to-end raw IP regressions across real encrypted WG/AWG peers.
//! Packet fixtures deliberately do not use the production forwarding codecs.

use super::{
    DnsRegistry, PeerSettings, Prepared, Running,
    backend::Backend,
    io::{Factory, IpSink, IpSource},
    test_support::{key, public},
};
use crate::{
    atomic::AtomicU64,
    config::wireguard::{
        WireguardBackendPolicy, WireguardDeviceConfig, WireguardKey, WireguardProvider,
        WireguardTraffic,
    },
    ip_stack::packet::PacketBuffer,
    socket_util::EgressSockets,
};
use WireguardProvider::{AwgTun, GotaTun};
use futures::FutureExt;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    panic::AssertUnwindSafe,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_util::sync::CancellationToken;

const A: usize = 0;
const B: usize = 1;
const UPSTREAM: usize = 2;
const MTU: u16 = 1408;
const DELIVERY: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(150);

fn profile(provider: WireguardProvider) -> Option<Value> {
    (provider == AwgTun).then(|| {
        json!({
            "version": "3.1", "s1": 12, "s2": 12, "s3": 12, "s4": 12,
            "h1": "101-110", "h2": "201-210", "h3": 301, "h4": "401-410",
            "random_trailers": true,
        })
    })
}

fn set_profile(protocol: &mut Value, provider: WireguardProvider) {
    if let Some(profile) = profile(provider) {
        protocol["amnezia"] = profile;
    }
}

mod carriers;
mod control;
#[cfg(all(unix, feature = "ffi"))]
mod embedded_endpoint_change;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod probe;
mod routes;
use super::backend::IpPair;
struct RawPeer {
    task: Option<JoinHandle<()>>,
    cancel: CancellationToken,
    input: mpsc::Sender<PacketBuffer>,
    output: Option<mpsc::Receiver<PacketBuffer>>,
    local: SocketAddr,
}

fn peer_config(provider: WireguardProvider, private: u8) -> WireguardDeviceConfig {
    WireguardDeviceConfig {
        id: format!("packet-test-peer-{private}"),
        traffic: WireguardTraffic::RawIp,
        backend: WireguardBackendPolicy::RequireUserspace,
        private_key: WireguardKey([private; 32]),
        addresses: vec![],
        peers: vec![],
        listen: None,
        bind_interface: None,
        peer_client_chain: None,
        mtu: MTU,
        inbound: None,
        resource_limits: Default::default(),
        amnezia: profile(provider).map(|value| serde_json::from_value(value).unwrap()),
    }
}
fn peer_settings(remote: u8, endpoint: Option<SocketAddr>) -> PeerSettings {
    PeerSettings {
        meter: None,
        public_key: serde_json::from_value(serde_json::json!(public(remote))).unwrap(),
        preshared_key: Some(WireguardKey([43; 32])),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        endpoint,
        keepalive: None,
    }
}
struct PeerChannels {
    input: mpsc::Sender<PacketBuffer>,
    output: mpsc::Receiver<PacketBuffer>,
    ip: IpPair,
}
impl PeerChannels {
    fn new(drops: Arc<AtomicU64>) -> Self {
        let (input, receiver) = mpsc::channel(32);
        let (sender, output) = mpsc::channel(32);
        let ip = IpPair {
            sink: IpSink {
                sender,
                wake: None,
                mtu: MTU,
                drops,
                budget: None,
            },
            source: IpSource { receiver, mtu: MTU },
        };
        Self { input, output, ip }
    }
}

async fn run_peer(
    mut device: Backend,
    shutdown: CancellationToken,
    released: tokio::sync::oneshot::Receiver<()>,
) {
    tokio::select! {
        _ = shutdown.cancelled() => {},
        _ = device.wait() => {},
    }
    device.stop().await;
    released
        .await
        .expect("peer did not release its encrypted UDP socket");
}

impl RawPeer {
    async fn start(
        provider: WireguardProvider,
        private: u8,
        remote: u8,
        endpoint: Option<SocketAddr>,
    ) -> Self {
        let config = peer_config(provider, private);
        let peer = peer_settings(remote, endpoint);
        let drops = Arc::default();
        let (udp, released, local) = Self::bind(Arc::clone(&drops));
        let PeerChannels { input, output, ip } = PeerChannels::new(drops);
        let device = Backend::start(provider, &config, vec![peer], udp, ip)
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_peer(device, cancel.clone(), released));
        Self {
            task: Some(task),
            cancel,
            input,
            output: Some(output),
            local,
        }
    }
    fn bind(drops: Arc<AtomicU64>) -> (Factory, tokio::sync::oneshot::Receiver<()>, SocketAddr) {
        Factory::new(
            Some("127.0.0.1:0".parse().unwrap()),
            None,
            drops,
            &EgressSockets::Standalone,
        )
        .unwrap()
    }

    async fn send(&self, packet: &[u8]) {
        self.input
            .send(PacketBuffer::copy_from_slice(packet))
            .await
            .unwrap();
    }

    async fn receive(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(timeout, self.output.as_mut().unwrap().recv())
            .await
            .ok()
            .map(|packet| {
                packet
                    .expect("encrypted peer stopped unexpectedly")
                    .to_vec()
            })
    }

    async fn expect(&mut self, original: &[u8], context: &str) {
        let received = self.receive(DELIVERY).await.expect(context);
        assert_eq!(received, after_one_router(original), "{context}");
    }

    async fn expect_quiet(&mut self, context: &str) {
        assert_eq!(self.receive(QUIET).await, None, "{context}");
    }

    async fn stop(mut self) {
        // GotaTun may be waiting on its plaintext sink: close it before joining.
        drop(self.output.take());
        self.cancel.cancel();
        self.task
            .take()
            .unwrap()
            .await
            .expect("encrypted peer cleanup panicked");
        std::net::UdpSocket::bind(self.local).expect("peer socket remained bound after stop");
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        drop(self.output.take());
        self.cancel.cancel();
    }
}

fn site_peer(private: u8, endpoint: SocketAddr, networks: &[&str]) -> Value {
    json!({
        "public_key": public(private), "pre_shared_key": key(43),
        "endpoint": endpoint.to_string(), "allowed_ips": networks,
    })
}

fn hub_config(port: u16, peers: &[RawPeer], ingress: WireguardProvider) -> Value {
    let mut hub = json!({
        "address": format!("127.0.0.1:{port}"),
        "protocol": {
            "type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
            "wireguard_name": format!("packet-hub-{port}"), "private_key": key(41),
            "addresses": ["10.77.0.1/32", "fd77::1/128"], "mtu": MTU,
            "peers": [
                site_peer(42, peers[A].local, &["10.77.0.2/32", "fd77::2/128", "10.10.0.0/24", "fd10::/64"]),
                site_peer(44, peers[B].local, &["10.77.0.3/32", "fd77::3/128", "10.20.0.0/24", "fd20::/64"]),
            ],
        },
        "rules": [
            {"masks": ["10.20.0.99/32", "fd20::99/128"], "action": "block"},
            {"masks": ["0.0.0.0/0", "::/0"], "action": "allow"},
        ],
    });
    set_profile(&mut hub["protocol"], ingress);
    hub
}

fn upstream_config(endpoint: SocketAddr, provider: WireguardProvider) -> Value {
    let mut client = json!({
        "client_group": "raw-upstream",
        "client_chains": [{
            "address": endpoint.to_string(),
            "protocol": {
                "type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
                "private_key": key(61), "public_key": public(62), "pre_shared_key": key(43),
                "addresses": ["10.77.9.2/32", "fd77:9::2/128"],
                "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive": 1, "mtu": 1280,
            },
        }],
    });
    set_profile(&mut client["client_chains"][0]["protocol"], provider);
    client
}

struct Fixture {
    running: Running,
    peers: Vec<RawPeer>,
    hub: SocketAddr,
    network: crate::resources::NetworkRevision,
}

impl Fixture {
    async fn start(
        ingress: WireguardProvider,
        egress: Option<WireguardProvider>,
        carrier: Option<Value>,
    ) -> Self {
        let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let hub = reservation.local_addr().unwrap();
        let mut peers = vec![
            RawPeer::start(ingress, 42, 41, Some(hub)).await,
            RawPeer::start(ingress, 44, 41, Some(hub)).await,
        ];
        let config = Self::configuration(ingress, egress, carrier, hub, &mut peers).await;
        Self::launch(config, reservation, hub, peers).await
    }

    async fn configuration(
        ingress: WireguardProvider,
        egress: Option<WireguardProvider>,
        carrier: Option<Value>,
        hub: SocketAddr,
        peers: &mut Vec<RawPeer>,
    ) -> Vec<Value> {
        let mut server = hub_config(hub.port(), peers, ingress);
        let mut config = vec![];
        if let Some(provider) = egress {
            peers.push(RawPeer::start(provider, 62, 61, None).await);
            let mut upstream = upstream_config(peers[UPSTREAM].local, provider);
            if let Some(carrier) = carrier {
                upstream["client_chains"][0]["protocol"]["peer_client_chain"] = carrier;
            }
            config.push(upstream);
            Self::add_upstream_rule(&mut server);
        }
        config.push(server);
        config
    }

    fn add_upstream_rule(server: &mut Value) {
        server["rules"].as_array_mut().unwrap().insert(
            1,
            json!({
                "masks": ["198.51.100.0/24", "2001:db8:feed::/64"], "action": "allow",
                "client_chain": "raw-upstream",
            }),
        );
    }
    async fn launch(
        config: Vec<Value>,
        reservation: std::net::UdpSocket,
        hub: SocketAddr,
        peers: Vec<RawPeer>,
    ) -> Self {
        let mut validated = crate::config::create_server_configs(
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap(),
        )
        .unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let prepared = Prepared::new(&mut validated, &resources).await.unwrap();
        drop(reservation);
        let mut running = Running::default();
        prepared
            .start(&mut DnsRegistry::new(&resources), &mut running)
            .await
            .unwrap();
        Self {
            running,
            peers,
            hub,
            network: resources.network_revision().clone(),
        }
    }

    async fn deliver(&mut self, from: usize, to: usize, packet: &[u8], context: &str) {
        self.peers[from].send(packet).await;
        self.peers[to].expect(packet, context).await;
    }

    async fn stop(mut self) {
        tokio::time::timeout(Duration::from_secs(3), self.running.stop())
            .await
            .expect("hub cancellation did not finish");
        std::net::UdpSocket::bind(self.hub)
            .expect("hub UDP socket remained bound after cancellation");
        for peer in self.peers.drain(..) {
            tokio::time::timeout(Duration::from_secs(3), peer.stop())
                .await
                .expect("encrypted peer cancellation did not finish");
        }
    }
}

// Internet checksum over independently assembled network-order reference bytes.
fn reference_checksum(bytes: &[u8]) -> u16 {
    let sum: u64 = bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| u64::from(*byte) << if index % 2 == 0 { 8 } else { 0 })
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    !(folded as u16)
}

fn ipv4(source: &str, destination: &str, protocol: u8, fragment: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x46, 0xb9, 0, 0, 0x72, 0x3a, 0, 0, 61, protocol, 0, 0];
    bytes.extend_from_slice(&source.parse::<Ipv4Addr>().unwrap().octets());
    bytes.extend_from_slice(&destination.parse::<Ipv4Addr>().unwrap().octets());
    // Unknown copied option: routers must preserve it, including on fragments.
    bytes.extend_from_slice(&[0x9e, 4, 0xa5, 0x5a]);
    bytes.extend_from_slice(body);
    let length = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&length.to_be_bytes());
    bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
    let checksum = reference_checksum(&bytes[..24]);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes
}

fn ipv6(source: &str, destination: &str, next: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x6a, 0xb5, 0x43, 0x21];
    bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&[next, 47]);
    bytes.extend_from_slice(&source.parse::<Ipv6Addr>().unwrap().octets());
    bytes.extend_from_slice(&destination.parse::<Ipv6Addr>().unwrap().octets());
    bytes.extend_from_slice(body);
    bytes
}

fn icmp4() -> Vec<u8> {
    let mut body = vec![8, 0, 0, 0, 0x5a, 0x72, 0, 1];
    body.extend_from_slice(b"unsolicited ICMP: no TCP or UDP flow");
    let checksum = reference_checksum(&body);
    body[2..4].copy_from_slice(&checksum.to_be_bytes());
    body
}

fn icmp6(source: &str, destination: &str) -> Vec<u8> {
    let mut body = vec![128, 0, 0, 0, 0x72, 0x5a, 0, 2];
    body.extend_from_slice(b"unsolicited IPv6 ICMP echo");
    let mut pseudo = source.parse::<Ipv6Addr>().unwrap().octets().to_vec();
    pseudo.extend_from_slice(&destination.parse::<Ipv6Addr>().unwrap().octets());
    pseudo.extend_from_slice(&(body.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&body);
    body[2..4].copy_from_slice(&reference_checksum(&pseudo).to_be_bytes());
    ipv6(source, destination, 58, &body)
}

fn packets(source4: &str, target4: &str, source6: &str, target6: &str) -> Vec<Vec<u8>> {
    let payload: Vec<u8> = (0..=96).map(|byte| byte ^ 0xa5).collect();
    let mut extension = vec![44, 0, 5, 2, 0xa5, 0x5a, 1, 0];
    // Hop-by-hop options followed by a noninitial fragment of protocol 253.
    extension.extend_from_slice(&[253, 0, 0, 17, 0x12, 0x34, 0x56, 0x78]);
    extension.extend_from_slice(&payload[..16]);
    vec![
        ipv4(source4, target4, 1, 0, &icmp4()),
        ipv4(source4, target4, 253, 0, &payload),
        ipv4(source4, target4, 253, 0x2000, &payload[..16]),
        ipv4(source4, target4, 253, 2, &payload[16..37]),
        icmp6(source6, target6),
        ipv6(source6, target6, 0, &extension),
        ipv6(source6, target6, 253, &payload),
    ]
}

fn after_one_router(original: &[u8]) -> Vec<u8> {
    let mut expected = original.to_vec();
    match expected[0] >> 4 {
        4 => {
            expected[8] -= 1;
            expected[10..12].fill(0);
            let header_length = usize::from(expected[0] & 15) * 4;
            let checksum = reference_checksum(&expected[..header_length]);
            expected[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        6 => expected[7] -= 1,
        _ => panic!("invalid reference packet"),
    }
    expected
}
