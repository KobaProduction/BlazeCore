use super::*;
#[tokio::test]
async fn tun_icmp_probe_requires_an_echo_reply_from_the_encrypted_peer() {
    for provider in [GotaTun, AwgTun] {
        check_tun_icmp_peer(provider).await;
    }
}

fn probe_document(
    peer: &RawPeer,
    provider: WireguardProvider,
    control: SocketAddr,
    secret: &str,
) -> Value {
    let source = crate::wireguard::test_support::client(peer.local.port());
    let protocol = source["client_chains"][0]["protocol"].clone();
    let mut outbound = json!({"server": peer.local.to_string(), "protocol": protocol});
    set_profile(&mut outbound["protocol"], provider);
    json!({
        "version": 1,
        "inbounds": { "tun": {"tun": {
            "device_name": "blaze-icmp-test",
            "auto_route": true,
            "addresses": ["10.233.0.1/30", "fd73:686f:6573::1/126"],
            "mtu": 1500,
            "bootstrap_dns": ["1.1.1.1:53", "9.9.9.9:53"],
            "auto_dns": true,
            "dns_hijack": true,
            "icmp_probe": {"listen":control, "secret":secret, "outbound":"wg"}
        }, "dns":{"servers":[{"url":"tcp://1.1.1.1","client_chain":"wg"}]}, "routing":"vpn"} },
        "outbounds": {"wg":outbound},
        "routing": {"vpn":{"rules":[], "default":{"type":"route", "target":"wg"}}}
    })
}
async fn launch_probe(doc: Value, reservation: std::net::TcpListener) -> Running {
    let config = crate::config::load_config_str(&doc.to_string()).unwrap();
    let mut validation = crate::config::create_server_configs(config).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let prepared = super::Prepared::new(&mut validation, &resources)
        .await
        .unwrap();
    let mut running = super::Running::default();
    drop(reservation);
    prepared
        .start(&mut crate::dns::DnsRegistry::new(&resources), &mut running)
        .await
        .unwrap();
    running
}
async fn check_tun_icmp_peer(provider: WireguardProvider) {
    let mut peer = RawPeer::start(provider, 41, 42, None).await;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let control = reservation.local_addr().unwrap();
    let secret = "1".repeat(64);
    let doc = probe_document(&peer, provider, control, &secret);
    let mut running = launch_probe(doc, reservation).await;
    let mut response = begin_icmp_probe(control, &secret, 2_000).await;
    check_icmp_echo_reply(&mut peer, &mut response).await;

    let mut no_reply = begin_icmp_probe(control, &secret, 250).await;
    check_icmp_echo_timeout(&mut peer, &mut no_reply).await;
    running.stop().await;
    peer.stop().await;
}

async fn echo_response(peer: &mut RawPeer) -> Vec<u8> {
    use smoltcp::wire::Ipv4Packet;
    let packet = peer
        .receive(DELIVERY)
        .await
        .expect("Echo Request crossed encrypted tunnel");
    let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
    let data = ip.payload();
    assert_eq!(
        (ip.src_addr().octets(), ip.dst_addr().octets(), data[0]),
        ([10, 77, 0, 2], [10, 77, 0, 1], 8)
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    let mut reply = Vec::new();
    etherparse::PacketBuilder::ipv4(ip.dst_addr().octets(), ip.src_addr().octets(), 64)
        .icmpv4_echo_reply(u16::from_be_bytes([data[4], data[5]]), 0)
        .write(&mut reply, &data[8..])
        .unwrap();
    reply
}
async fn check_icmp_echo_reply(peer: &mut RawPeer, response: &mut tokio::net::TcpStream) {
    let reply = echo_response(peer).await;
    peer.send(&reply).await;
    let status = read_icmp_probe_status(response).await;
    assert_eq!(status[0], 0);
    assert!(u64::from_be_bytes(status[1..].try_into().unwrap()) >= 40_000);
}

async fn check_icmp_echo_timeout(peer: &mut RawPeer, response: &mut tokio::net::TcpStream) {
    assert!(peer.receive(DELIVERY).await.is_some());
    assert_eq!(read_icmp_probe_status(response).await[0], 1);
}

async fn read_icmp_probe_status(response: &mut tokio::net::TcpStream) -> [u8; 9] {
    use tokio::io::AsyncReadExt;
    let mut status = [0; 9];
    tokio::time::timeout(DELIVERY, response.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    status
}

async fn begin_icmp_probe(
    control: SocketAddr,
    secret: &str,
    timeout: u16,
) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(control).await.unwrap();
    let mut query = Vec::new();
    query.extend_from_slice(secret.as_bytes());
    query.extend_from_slice(&Ipv4Addr::new(10, 77, 0, 1).to_ipv6_mapped().octets());
    query.extend_from_slice(&timeout.to_be_bytes());
    stream.write_all(&query).await.unwrap();
    stream
}
