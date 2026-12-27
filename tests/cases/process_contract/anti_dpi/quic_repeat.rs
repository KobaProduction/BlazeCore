use std::{io::ErrorKind, net::SocketAddr, time::Duration};

use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};

use super::diagnostics::{
    SECRET, anti_dpi_rejection_totals, configured_anti_dpi_plans,
    configured_anti_dpi_plans_without_udp_repeats, connections_snapshot, rules_snapshot,
};
use super::discord::{voice_ip_discovery_request, voice_ip_discovery_response};
use super::{
    ORDINARY, PROTECTED, Process, check_tcp_exchange, quinn_initial, quinn_initials, replace_config,
};

async fn receive_datagrams<'a>(
    origin: &UdpSocket,
    expected: impl IntoIterator<Item = &'a [u8]>,
) -> SocketAddr {
    let mut buffer = vec![0; 8192];
    let mut source = None;
    for expected in expected {
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(3), origin.recv_from(&mut buffer))
                .await
                .expect("expected input did not reach the UDP origin")
                .unwrap();
        assert_eq!(&buffer[..len], expected);
        assert_eq!(*source.get_or_insert(peer), peer);
    }
    source.unwrap()
}

async fn response_after<'a>(
    origin: &UdpSocket,
    expected: impl IntoIterator<Item = &'a [u8]>,
) -> SocketAddr {
    let source = receive_datagrams(origin, expected).await;
    origin.send_to(b"accepted", source).await.unwrap();
    source
}

async fn opens(proxy: SocketAddr) -> Socks5UdpAssociation {
    Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap()
}

async fn exchange(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    bytes: &[u8],
    copies: usize,
) -> SocketAddr {
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    exchange_to(association, origin, destination, bytes, copies).await
}

async fn exchange_to(
    association: &Socks5UdpAssociation,
    origin: &UdpSocket,
    destination: SocksDestination,
    bytes: &[u8],
    copies: usize,
) -> SocketAddr {
    let (response, peer) = tokio::join!(
        association.send_to_with_timeout(destination, bytes, Duration::from_secs(3)),
        response_after(origin, std::iter::repeat_n(bytes, copies))
    );
    assert_eq!(response.unwrap(), b"accepted");
    peer
}

async fn no_extra_copy(origin: &UdpSocket) {
    let mut buffer = [0; 8192];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), origin.recv_from(&mut buffer))
            .await
            .is_err(),
        "unexpected datagram at the local UDP origin"
    );
}

async fn send_initial(association: &Socks5UdpAssociation, datagram: &[u8]) {
    let destination = SocksDestination::Ip("127.0.0.1:443".parse().unwrap());
    let datagram = encode_udp_datagram(&destination, datagram).unwrap();
    association
        .socket()
        .send_to(&datagram, association.relay_addr())
        .await
        .unwrap();
}

#[tokio::test]
async fn anti_dpi_quic_initial_repeat_recovers_one_dropped_initial() {
    initial::recover().await
}

async fn start_direct(
    config: &serde_json::Value,
    reservation: std::net::TcpListener,
) -> (tempfile::TempDir, Process) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (dir, proxy)
}

#[tokio::test]
async fn anti_dpi_quic_initial_repeat_accepts_out_of_order_client_hello_fragments() {
    initial::out_of_order().await
}

async fn start_atomic<const N: usize>(
    config: &serde_json::Value,
    reservations: [std::net::TcpListener; N],
) -> (tempfile::TempDir, Process) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, config);
    drop(reservations);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (directory, proxy)
}

#[tokio::test]
async fn anti_dpi_quic_version_negotiation_shares_repeat_budget_across_versions() {
    initial::negotiate_versions().await
}

#[tokio::test]
async fn anti_dpi_named_direct_outbound_selects_profiles_per_transport() {
    routes::per_transport().await
}

#[tokio::test]
async fn anti_dpi_profiled_udp_accepts_only_the_selected_peer() {
    routes::selected_peer().await
}

#[tokio::test]
async fn anti_dpi_quic_repeat_budget_limits_fixed_and_mapped_profiles() {
    budget::compare().await
}

#[tokio::test]
async fn anti_dpi_named_direct_udp_initial_repeat_selects_one_protocol() {
    routes::one_protocol().await
}

#[tokio::test]
async fn anti_dpi_named_direct_udp_protocol_profiles_retain_the_first_decision() {
    decisions::retain().await
}

#[tokio::test]
async fn anti_dpi_quic_reload_retains_the_association_and_releases_its_sockets_on_close() {
    reload::release().await
}

#[path = "quic_repeat/initial.rs"]
mod initial;

#[path = "quic_repeat/routes.rs"]
mod routes;

#[path = "quic_repeat/budget.rs"]
mod budget;

#[path = "quic_repeat/decisions.rs"]
mod decisions;

#[path = "quic_repeat/reload.rs"]
mod reload;
