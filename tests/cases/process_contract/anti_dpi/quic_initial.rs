use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::socks5::{
    Socks5UdpAssociation, SocksDestination, decode_udp_datagram, encode_udp_datagram,
};
use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;
use serde_json::{Value, json};

use super::{Process, quinn_initials};

async fn exchange(proxy: SocketAddr, packets: &[&[u8]], suffix: &[u8]) {
    let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap();
    let socket = association.socket();
    let relay = association.relay_addr();
    let target = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    for packet in packets {
        let datagram = encode_udp_datagram(&target, packet).unwrap();
        socket.send_to(&datagram, relay).await.unwrap();
    }
    check_responses(socket, relay, packets, suffix).await;
}

async fn check_responses(
    socket: &tokio::net::UdpSocket,
    relay: std::net::SocketAddr,
    packets: &[&[u8]],
    suffix: &[u8],
) {
    let mut response = vec![0; 4096];
    for packet in packets {
        let (len, source) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut response))
                .await
                .expect("the QUIC association did not forward its initial datagrams")
                .unwrap();
        assert_eq!(source, relay);
        assert_eq!(
            decode_udp_datagram(&response[..len]).unwrap(),
            [*packet, suffix].concat()
        );
    }
}

#[tokio::test]
async fn anti_dpi_quic_initial_reassembles_and_replays_multiple_socks_datagrams() {
    let named = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/named")
        .await
        .unwrap();
    let fallback = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/fallback")
        .await
        .unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    let config = proxy_config(addr, named.local_addr(), fallback.local_addr());
    let (_directory, _process) = start_proxy(config, reservation).await;
    let flight = quinn_initials(rustls::NamedGroup::X25519MLKEM768, 2).await;
    let first = flight[0].as_slice();
    let second = flight[1].as_slice();
    assert_ne!(first, second);

    exchange(addr, &[first, second], b"/named").await;
    exchange(addr, &[second, first], b"/named").await;
    exchange(addr, &[first], b"/fallback").await;
}

async fn start_proxy(
    config: serde_json::Value,
    reservation: std::net::TcpListener,
) -> (tempfile::TempDir, Process) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (dir, proxy)
}

fn proxy_config(
    addr: std::net::SocketAddr,
    named: std::net::SocketAddr,
    fallback: std::net::SocketAddr,
) -> Value {
    json!([{
        "address": addr,
        "protocol": {"type": "socks"},
        "sniff": true,
        "rules": [
            {
                "conditions": {"all": [{"protocol": "quic"}, {"domain": ["quic.test"]}]},
                "override_address": named,
            },
            {
                "conditions": {"network": "udp"},
                "override_address": fallback,
            }
        ]
    }])
}
