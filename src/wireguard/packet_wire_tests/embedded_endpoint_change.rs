use super::*;
use crate::config::wireguard::WireguardPeer;
use crate::tcp::chain_builder::ClientTransportFactory;
use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, RecordType, rdata::A},
};
use tokio::{net::UdpSocket, sync::watch};
use tokio_util::task::AbortOnDropHandle;

async fn relay(front: UdpSocket, peer: SocketAddr) {
    let mut bytes = [0; 2048];
    let mut client = None;
    loop {
        let (len, from) = front.recv_from(&mut bytes).await.unwrap();
        let target = if from == peer {
            client
        } else {
            client = Some(from);
            Some(peer)
        };
        if let Some(target) = target {
            front.send_to(&bytes[..len], target).await.unwrap();
        }
    }
}

async fn serve_dns(socket: UdpSocket, address: watch::Receiver<Ipv4Addr>) {
    let mut bytes = [0; 2048];
    loop {
        let (len, client) = socket.recv_from(&mut bytes).await.unwrap();
        let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
        let question = &response.queries[0];
        assert_eq!(question.name().to_ascii(), "wg-refresh.test.");
        if question.query_type == RecordType::A {
            response.add_answer(Record::from_rdata(
                question.name().clone(),
                600,
                RData::A(A(*address.borrow())),
            ));
        }
        socket
            .send_to(&response.to_vec().unwrap(), client)
            .await
            .unwrap();
    }
}

use crate::packet_router::Attachment;
use crate::wireguard::packet_provider;
fn upstream_peer(port: u16) -> WireguardPeer {
    WireguardPeer {
        public_key: serde_json::from_value(serde_json::json!(public(62))).unwrap(),
        pre_shared_key: Some(WireguardKey([43; 32])),
        endpoint: Some(format!("wg-refresh.test.:{port}")),
        allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        persistent_keepalive: 1,
    }
}
fn client_config(provider: WireguardProvider, port: u16) -> WireguardDeviceConfig {
    WireguardDeviceConfig {
        id: "embedded-dns-refresh".to_owned(),
        addresses: vec!["10.77.9.2/32".to_owned(), "fd77:9::2/128".to_owned()],
        peers: vec![upstream_peer(port)],
        listen: Some("127.0.0.1:0".parse().unwrap()),
        resource_limits: crate::resources::PacketResourceLimits {
            tcp_buffer_size: 32 * 1024,
            ..Default::default()
        },
        ..peer_config(provider, 61)
    }
}
async fn deliver(
    outgoing: &mpsc::Sender<PacketBuffer>,
    peer: &mut RawPeer,
    packet: &[u8],
    context: &str,
) {
    tokio::time::timeout(DELIVERY, async {
        loop {
            outgoing
                .send(PacketBuffer::copy_from_slice(packet))
                .await
                .unwrap();
            if let Some(received) = peer.receive(QUIET).await {
                assert_eq!(received, packet);
                break;
            }
        }
    })
    .await
    .expect(context);
}

async fn prepare_client(
    config: WireguardDeviceConfig,
    dns_address: SocketAddr,
    resources: &Arc<crate::resources::ResourceScope>,
) -> packet_provider::Prepared {
    let mut validated = crate::config::create_server_configs(Vec::new()).unwrap();
    validated.wireguard_bootstrap_dns = Some(dns_address);
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let egress = EgressSockets::required(Arc::new(crate::tun::NoOpSocketProtector));
    let transport = ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        &egress,
    );
    let resolver = crate::dns::wireguard_endpoint_resolver(&validated, &[], &transport)
        .await
        .unwrap();
    packet_provider::Prepared::new(config, resolver, &transport, &validated, &[], None)
        .await
        .unwrap()
}

struct Relays {
    port: u16,
    old: AbortOnDropHandle<()>,
    _new: AbortOnDropHandle<()>,
}
impl Relays {
    async fn start(peer: &RawPeer) -> Self {
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = old.local_addr().unwrap().port();
        let new = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), port))
            .await
            .unwrap();
        let old_relay = AbortOnDropHandle::new(tokio::spawn(relay(old, peer.local)));
        let _new_relay = AbortOnDropHandle::new(tokio::spawn(relay(new, peer.local)));
        Self {
            port,
            old: old_relay,
            _new: _new_relay,
        }
    }
}
struct Client {
    outgoing: mpsc::Sender<PacketBuffer>,
    delivered: mpsc::Receiver<PacketBuffer>,
    running: packet_provider::Running,
}
impl Client {
    async fn start(prepared: packet_provider::Prepared) -> Self {
        let (incoming, delivered) = mpsc::channel(32);
        let (outgoing, plaintext) = mpsc::channel(32);
        let port = Attachment {
            input: incoming,
            output: plaintext,
            drops: Arc::default(),
            budget: Arc::new(tokio::sync::Semaphore::new(128)),
        };
        let running = prepared
            .start(port, None, CancellationToken::new())
            .await
            .unwrap();
        Self {
            running,
            outgoing,
            delivered,
        }
    }
    async fn initial(&self, peer: &mut RawPeer) {
        let before = ipv4("10.77.9.2", "198.51.100.1", 253, 0, b"before");
        deliver(
            &self.outgoing,
            peer,
            &before,
            "initial DNS endpoint was unreachable",
        )
        .await;
    }
    async fn reconnected(&mut self, peer: &mut RawPeer) {
        let after = ipv6("fd77:9::2", "2001:db8::1", 253, b"after");
        deliver(
            &self.outgoing,
            peer,
            &after,
            "fresh DNS address did not carry packets",
        )
        .await;
        let reply = ipv6("2001:db8::1", "fd77:9::2", 253, b"reply");
        peer.send(&reply).await;
        let received = tokio::time::timeout(DELIVERY, self.delivered.recv())
            .await
            .expect("reverse packet did not follow the new endpoint")
            .unwrap();
        assert_eq!(received.to_vec(), reply);
    }
}
async fn verify(provider: WireguardProvider) {
    let mut peer = RawPeer::start(provider, 62, 61, None).await;
    let relays = Relays::start(&peer).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap = dns.local_addr().unwrap();
    let (dns_address, answers) = watch::channel(Ipv4Addr::LOCALHOST);
    let _dns = AbortOnDropHandle::new(tokio::spawn(serve_dns(dns, answers)));

    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = client_config(provider, relays.port);
    let prepared = prepare_client(config, bootstrap, &resources).await;
    let mut client = Client::start(prepared).await;
    client.initial(&mut peer).await;
    relays.old.abort();
    while peer.receive(QUIET).await.is_some() {}
    dns_address.send_replace(Ipv4Addr::new(127, 0, 0, 2));
    resources.network_revision().embedded_path_changed();
    client.reconnected(&mut peer).await;
    client.running.stop().await;
    peer.stop().await;
}

#[tokio::test]
async fn wireguard_reconnects_to_new_bootstrap_dns_address() {
    verify(GotaTun).await;
}

#[tokio::test]
async fn amnezia_reconnects_to_new_bootstrap_dns_address() {
    verify(AwgTun).await;
}
