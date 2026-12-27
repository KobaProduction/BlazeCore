use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, time::timeout};

use super::npcap_capture::{Capture, CapturedUdp};
use super::{Process, replace_config};

const WAIT: Duration = Duration::from_secs(3);
const REPLY: &[u8] = b"owned IPv4 UDP reply";

async fn origin_exchange(origin: &UdpSocket, request: &[u8]) -> SocketAddr {
    let mut buffer = [0; 128];
    let (length, peer) = origin.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..length], request);
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(origin.send_to(REPLY, peer).await.unwrap(), REPLY.len());
    peer
}

async fn observe_datagram(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    target: SocketAddrV4,
    capture: &mut Capture,
    request: &[u8],
) -> CapturedUdp {
    let (reply, peer, packet) = tokio::join!(
        association.send_to_with_timeout(SocksDestination::Ip(target.into()), request, WAIT),
        origin_exchange(origin, request),
        capture.receive(request, WAIT),
    );
    assert_eq!(reply.unwrap(), REPLY);
    let packet = packet.expect("observe the outbound UDP datagram on the Npcap loopback device");
    assert_eq!(packet.source_port, peer.port());
    packet
}

#[tokio::test]
#[ignore = "requires installed Npcap and an explicit absolute BLAZECORE_TEST_WPCAP"]
async fn named_direct_udp_sets_ipv4_df_and_ttl_in_loopback_capture() {
    let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = ipv4_target(&origin);
    let default_ttl = u8::try_from(origin.ttl().unwrap()).unwrap();
    let configured_ttl = if default_ttl == 37 { 41u8 } else { 37u8 };
    let mut capture = Capture::open(target).expect("open a filtered local Npcap capture");
    let ([ordinary, selected], _directory, _process) = start_proxy(target, configured_ttl).await;

    timeout(
        Duration::from_secs(15),
        check_capture(
            &origin,
            target,
            &mut capture,
            [ordinary, selected],
            (configured_ttl, default_ttl),
        ),
    )
    .await
    .expect("the owned SOCKS UDP capture exchange timed out");
}

fn ipv4_target(origin: &tokio::net::UdpSocket) -> SocketAddrV4 {
    let SocketAddr::V4(target) = origin.local_addr().unwrap() else {
        unreachable!("the fixture owns an IPv4 origin");
    };
    target
}

async fn start_proxy(
    target: SocketAddrV4,
    configured_ttl: u8,
) -> ([SocketAddr; 2], tempfile::TempDir, Process) {
    let ordinary_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let selected_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ordinary = ordinary_listener.local_addr().unwrap();
    let selected = selected_listener.local_addr().unwrap();
    let config = json!([
        {"client_group": "df-direct", "client_chain": "direct",
         "udp_dont_fragment": true, "udp_hop_limit": configured_ttl, "udp_hop_limit_datagrams": 2},
        listener(target,ordinary, "direct"),
        listener(target,selected, "df-direct"),
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop((ordinary_listener, selected_listener));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    ([ordinary, selected], directory, process)
}

fn listener(target: SocketAddrV4, address: std::net::SocketAddr, chain: &str) -> Value {
    json!({
        "address": address, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [
            {"conditions": {"all": [
                {"network": "udp"}, {"ip_cidr": ["127.0.0.1/32"]},
                {"destination_port": [target.port()]}
            ]}, "client_chain": chain},
            {"conditions": {"any_destination": true}, "action": "block"}
        ],
    })
}

async fn selected_datagrams(
    selected: &Socks5UdpAssociation,
    origin: &tokio::net::UdpSocket,
    target: SocketAddrV4,
    capture: &mut Capture,
) -> Vec<CapturedUdp> {
    let mut selected_packets = Vec::new();
    for request in [
        b"named Direct first".as_slice(),
        b"named Direct second",
        b"named Direct third",
    ] {
        selected_packets.push(observe_datagram(selected, origin, target, capture, request).await);
    }
    selected_packets
}

fn assert_capture(
    ordinary_before: CapturedUdp,
    ordinary_after: CapturedUdp,
    selected_packets: Vec<CapturedUdp>,
    configured_ttl: u8,
    default_ttl: u8,
) {
    let observed: Vec<_> = selected_packets.iter().map(|packet| packet.ttl).collect();
    log_capture(
        &ordinary_before,
        &ordinary_after,
        &selected_packets,
        &observed,
    );
    assert_eq!(ordinary_before.ttl, default_ttl);
    assert_eq!(ordinary_after.ttl, default_ttl);
    assert_eq!(ordinary_before.source_port, ordinary_after.source_port);
    assert_eq!(observed, [configured_ttl, configured_ttl, default_ttl]);
    for packet in &selected_packets {
        assert!(packet.dont_fragment, "the configured outbound lost IPv4 DF");
        assert_eq!(packet.source_port, selected_packets[0].source_port);
    }
}

fn log_capture(
    ordinary_before: &CapturedUdp,
    ordinary_after: &CapturedUdp,
    selected_packets: &[CapturedUdp],
    observed: &[u8],
) {
    println!(
        "IPv4 DF observed: ordinary=[{}, {}], named Direct={:?}",
        ordinary_before.dont_fragment,
        ordinary_after.dont_fragment,
        selected_packets
            .iter()
            .map(|packet| packet.dont_fragment)
            .collect::<Vec<_>>(),
    );
    println!(
        "IPv4 TTL observed: ordinary=[{}, {}], named Direct={observed:?}",
        ordinary_before.ttl, ordinary_after.ttl,
    );
}

async fn check_capture(
    origin: &tokio::net::UdpSocket,
    target: SocketAddrV4,
    capture: &mut Capture,
    [ordinary, selected]: [SocketAddr; 2],
    (configured_ttl, default_ttl): (u8, u8),
) {
    let ordinary = Socks5UdpAssociation::connect("127.0.0.1", ordinary.port())
        .await
        .unwrap();
    let selected = Socks5UdpAssociation::connect("127.0.0.1", selected.port())
        .await
        .unwrap();
    let ordinary_before =
        observe_datagram(&ordinary, origin, target, capture, b"ordinary before").await;
    let selected_packets = selected_datagrams(&selected, origin, target, capture).await;

    let ordinary_after =
        observe_datagram(&ordinary, origin, target, capture, b"ordinary after").await;
    assert_capture(
        ordinary_before,
        ordinary_after,
        selected_packets,
        configured_ttl,
        default_ttl,
    );
}
