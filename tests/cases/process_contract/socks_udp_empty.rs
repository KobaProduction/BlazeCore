use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::time::Duration;

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::Process;

#[tokio::test]
async fn socks_udp_direct_preserves_empty_first_datagram_and_reply() {
    for (ip, cidr) in [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), "127.0.0.1/32"),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), "::1/128"),
    ] {
        check_family(ip, cidr).await;
    }
}

async fn check_family(ip: IpAddr, cidr: &str) {
    let listen = SocketAddr::new(ip, 0);
    let origin = UdpSocket::bind(listen).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = TcpListener::bind(listen).unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("stand.json");
    write_proxy(&path, proxy_addr, origin_addr, cidr);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    timeout(
        Duration::from_secs(5),
        exchange(ip, proxy_addr, origin_addr, &origin),
    )
    .await
    .unwrap_or_else(|_| panic!("SOCKS UDP exchange timed out over {ip}"));
}

fn write_proxy(
    path: &std::path::Path,
    proxy_addr: SocketAddr,
    origin_addr: SocketAddr,
    cidr: &str,
) {
    let config = json!([{
        "address": proxy_addr,
        "protocol": {"type": "socks"},
        "sniff": false,
        "rules": [{
            "conditions": {"all": [
                {"network": "udp"}, {"ip_cidr": [cidr]},
                {"destination_port": [origin_addr.port()]}
            ]},
            "client_chain": "direct",
        }],
    }]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
}

async fn exchange(
    ip: IpAddr,
    proxy_addr: SocketAddr,
    origin_addr: SocketAddr,
    origin: &tokio::net::UdpSocket,
) {
    let udp = Socks5UdpAssociation::connect(&ip.to_string(), proxy_addr.port())
        .await
        .unwrap();
    let relay = udp.relay_addr();
    assert_eq!(relay.ip(), ip);
    let dest = SocksDestination::Ip(origin_addr);
    let mut peer = None;
    let mut buf = [0; 128];

    for (request, reply) in [
        (b"".as_slice(), b"".as_slice()),
        (b"next request".as_slice(), b"next reply".as_slice()),
        (b"".as_slice(), b"".as_slice()),
    ] {
        let frame = encode_udp_datagram(&dest, request).unwrap();
        udp.socket().send_to(&frame, relay).await.unwrap();
        reply_to_origin(origin, ip, &mut buf, &mut peer, (request, reply)).await;
        check_reply(&udp, relay, &mut buf, &dest, reply).await;
    }
}

async fn reply_to_origin(
    origin: &UdpSocket,
    ip: IpAddr,
    buffer: &mut [u8; 128],
    established_peer: &mut Option<SocketAddr>,
    (request, reply): (&[u8], &[u8]),
) {
    let (length, peer) = origin.recv_from(buffer).await.unwrap();
    assert_eq!(&buffer[..length], request);
    assert_eq!(peer.ip(), ip);
    assert_eq!(peer, *established_peer.get_or_insert(peer));
    assert_eq!(origin.send_to(reply, peer).await.unwrap(), reply.len());
}

async fn check_reply(
    association: &Socks5UdpAssociation,
    relay: std::net::SocketAddr,
    buffer: &mut [u8; 128],
    destination: &SocksDestination,
    reply: &[u8],
) {
    let (length, source) = association.socket().recv_from(buffer).await.unwrap();
    assert_eq!(source, relay);
    let expected = encode_udp_datagram(destination, reply).unwrap();
    assert_eq!(&buffer[..length], expected);
}
