use std::{
    future::{Future, ready},
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use serde_json::{Value, json};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};

use super::diagnostics::{SECRET, connections_snapshot};
use super::discord::{DISCOVERY_SSRC, voice_ip_discovery_request, voice_ip_discovery_response};
use super::stun::{binding_packet, binding_success};
use super::{Process, replace_config};

const REPEAT_DELAY_MS: u64 = 90;
const MIN_OBSERVED_GAP: Duration = Duration::from_millis(35);
const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(REPEAT_DELAY_MS * 2 + 120);

fn local_udp_listener(address: SocketAddr, origin: SocketAddr, chain: &str) -> Value {
    json!({
        "address": address, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"all": [
                {"network": "udp"}, {"ip_cidr": ["127.0.0.1/32"]},
                {"destination_port": [origin.port()]},
            ]}, "client_chain": chain},
            {"conditions": {"any_destination": true}, "action": "block"},
        ]
    })
}

async fn receive_original_or_copy(origin: &UdpSocket, request: &[u8]) -> (SocketAddr, Instant) {
    let mut buffer = [0; 128];
    let (length, peer) = timeout(WAIT, origin.recv_from(&mut buffer))
        .await
        .expect("expected the original or a scheduled repeat at the owned UDP origin")
        .unwrap();
    let arrival = Instant::now();
    assert_eq!(&buffer[..length], request);
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    (peer, arrival)
}

type ResponseBuilder<const N: usize, const R: usize> = fn(&[u8; N], SocketAddr) -> [u8; R];

async fn paced_exchange<const N: usize, const R: usize>(
    (association, origin): (&Socks5UdpAssociation, &UdpSocket),
    request: &[u8; N],
    (expected_repeats, minimum_gap): (usize, Duration),
    before_reply: impl Future<Output = ()>,
    build_response: ResponseBuilder<N, R>,
) -> SocketAddr {
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let answer = async {
        let original_peer = check_copies(origin, request, expected_repeats, minimum_gap).await;
        before_reply.await;
        let response = build_response(request, original_peer);
        assert_eq!(
            origin.send_to(&response, original_peer).await.unwrap(),
            response.len(),
        );
        (original_peer, response)
    };
    let (reply, (peer, expected)) = tokio::join!(
        association.send_to_with_timeout(target, request, WAIT),
        answer,
    );
    assert_eq!(reply.unwrap().as_slice(), expected.as_slice());
    peer
}

async fn assert_no_scheduled_copy(origin: &UdpSocket, quiet: Duration) {
    let mut packet = [0; 128];
    assert!(
        timeout(quiet, origin.recv_from(&mut packet)).await.is_err(),
        "an unexpected UDP copy reached the owned origin",
    );
}

#[tokio::test]
async fn anti_dpi_udp_repeat_paces_copies_and_cancels_on_peer_reply() {
    let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = paced_config(origin_addr, proxy);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop(reservation);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    timeout(Duration::from_secs(8), check_paced(origin, proxy))
        .await
        .expect("the owned SOCKS UDP pacing exchanges timed out");
}

#[tokio::test]
async fn anti_dpi_one_shot_udp_repeats_pace_standalone_and_mapped_profiles() {
    let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let ([discord_proxy, stun_proxy, mapped_proxy], _process, _directory) =
        start_mapped_profiles(origin_addr).await;

    timeout(
        Duration::from_secs(8),
        check_mapped(origin, discord_proxy, stun_proxy, mapped_proxy),
    )
    .await
    .expect("the standalone and mapped SOCKS UDP pacing exchanges timed out");
}

async fn start_mapped_profiles(
    origin_addr: SocketAddr,
) -> ([SocketAddr; 3], Process, tempfile::TempDir) {
    let reserve = || std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let reservations = [reserve(), reserve(), reserve()];
    let proxies = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let [discord_proxy, stun_proxy, mapped_proxy] = proxies;
    let config = mapped_config(origin_addr, discord_proxy, stun_proxy, mapped_proxy);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop(reservations);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (proxies, process, directory)
}

async fn assert_repeat_note(
    controller: SocketAddr,
    association: &Socks5UdpAssociation,
    expected: &str,
) {
    let source_port = association
        .socket()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    let snapshot = connections_snapshot(controller).await;
    let flow = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == "udp" && flow["metadata"]["sourcePort"] == source_port
        })
        .expect("the active SOCKS UDP flow must be present");
    check_note(flow, expected);
}

fn check_note(flow: &Value, expected: &str) {
    let note = flow["notes"]
        .as_array()
        .expect("the active flow must include its opt-in notes")
        .iter()
        .find(|note| note["text"] == expected)
        .unwrap_or_else(|| panic!("missing connection note {expected:?}"));
    assert_eq!(note["phase"], "setup");
    assert!(note["elapsedUs"].is_u64());
}

async fn budgeted_association<const N: usize, const R: usize>(
    (proxy, origin): (SocketAddr, &UdpSocket),
    (first, next): (&[u8; N], &[u8; N]),
    allowed_repeats: usize,
    expected_note: (SocketAddr, &str),
    build_response: ResponseBuilder<N, R>,
) -> (Socks5UdpAssociation, SocketAddr) {
    let association = associate(proxy).await;
    // Keep the receiver silent while the byte or time limit suppresses the other copies.
    let first_peer = paced_exchange(
        (&association, origin),
        first,
        (allowed_repeats, Duration::ZERO),
        wait_for_budget_note(origin, &association, expected_note),
        build_response,
    )
    .await;
    let path = (&association, origin);
    let next_peer =
        paced_exchange(path, next, (0, Duration::ZERO), ready(()), build_response).await;
    assert_eq!(next_peer, first_peer);
    (association, first_peer)
}

#[tokio::test]
async fn anti_dpi_one_shot_udp_repeats_apply_byte_and_time_budgets() {
    let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let ([stun_proxy, discord_proxy, controller], _process, _directory) =
        start_time_budgets(origin_addr).await;

    timeout(
        Duration::from_secs(8),
        check_budget(origin, stun_proxy, discord_proxy, controller),
    )
    .await
    .expect("the owned SOCKS UDP byte and time budget exchanges timed out");
}

async fn start_time_budgets(
    origin_addr: SocketAddr,
) -> ([SocketAddr; 3], Process, tempfile::TempDir) {
    let reserve = || std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (stun, discord) = (reserve(), reserve());
    let controller_reservation = reserve();
    let stun_proxy = stun.local_addr().unwrap();
    let discord_proxy = discord.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = budget_config(origin_addr, stun_proxy, discord_proxy, controller);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop((stun, discord, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    ([stun_proxy, discord_proxy, controller], process, directory)
}

const DISCORD_DELAY_MS: u64 = 80;
const DISCORD_MIN_GAP: Duration = Duration::from_millis(30);

async fn check_copies(
    origin: &UdpSocket,
    request: &[u8],
    expected_repeats: usize,
    minimum_gap: Duration,
) -> SocketAddr {
    let (original_peer, mut previous) = receive_original_or_copy(origin, request).await;
    // Check a lower bound with scheduler margin. Exact timer deadlines are covered
    // using the paused clock in the repeat scheduler tests.
    for _ in 0..expected_repeats {
        let (peer, arrival) = receive_original_or_copy(origin, request).await;
        assert_eq!(peer, original_peer);
        let gap = arrival.duration_since(previous);
        assert!(
            gap >= minimum_gap,
            "observed two UDP datagrams only {gap:?} apart",
        );
        previous = arrival;
    }
    original_peer
}

fn paced_config(origin_addr: SocketAddr, proxy: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "paced": {"strategy": "udp_initial_repeat", "repeat_copies": 2,
                      "repeat_delay_ms": REPEAT_DELAY_MS},
        }}},
        {"client_group": "paced-direct", "client_chain": "direct", "anti_dpi": "paced"},
        local_udp_listener(proxy, origin_addr, "paced-direct"),
    ])
}

async fn check_paced(origin: UdpSocket, proxy: SocketAddr) {
    let delayed = associate(proxy).await;
    let request = voice_ip_discovery_request();
    let paced_peer = paced_exchange(
        (&delayed, &origin),
        &request,
        (2, MIN_OBSERVED_GAP),
        ready(()),
        voice_ip_discovery_response,
    )
    .await;
    let (_replied, replied_peer) = check_cancelled_repeat(proxy, &origin, request).await;
    assert_ne!(paced_peer, replied_peer);
    assert_no_scheduled_copy(&origin, QUIET).await;
}

async fn check_cancelled_repeat(
    proxy: SocketAddr,
    origin: &UdpSocket,
    request: [u8; 74],
) -> (Socks5UdpAssociation, SocketAddr) {
    let replied = associate(proxy).await;
    let mut next = request;
    next[4..8].copy_from_slice(&(DISCOVERY_SSRC + 1).to_be_bytes());
    let replied_peer = paced_exchange(
        (&replied, origin),
        &next,
        (0, MIN_OBSERVED_GAP),
        ready(()),
        voice_ip_discovery_response,
    )
    .await;
    (replied, replied_peer)
}

fn mapped_config(
    origin_addr: SocketAddr,
    discord_proxy: SocketAddr,
    stun_proxy: SocketAddr,
    mapped_proxy: SocketAddr,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "paced-discord": {"strategy": "discord_discovery_repeat", "repeat_copies": 2,
                              "repeat_delay_ms": DISCORD_DELAY_MS},
            "paced-stun": {"strategy": "stun_binding_repeat", "repeat_copies": 2,
                           "repeat_delay_ms": REPEAT_DELAY_MS},
        }}},
        {"client_group": "discord-direct", "client_chain": "direct", "anti_dpi": "paced-discord"},
        {"client_group": "stun-direct", "client_chain": "direct", "anti_dpi": "paced-stun"},
        {"client_group": "mapped-direct", "client_chain": "direct", "anti_dpi": {
            "udp": {"discord": "paced-discord", "stun": "paced-stun", "unmatched": "reject"}
        }},
        local_udp_listener(discord_proxy, origin_addr, "discord-direct"),
        local_udp_listener(stun_proxy, origin_addr, "stun-direct"),
        local_udp_listener(mapped_proxy, origin_addr, "mapped-direct"),
    ])
}

async fn check_mapped(
    origin: UdpSocket,
    discord_proxy: SocketAddr,
    stun_proxy: SocketAddr,
    mapped_proxy: SocketAddr,
) {
    let mut live_associations = Vec::new();
    for (discord_proxy, stun_proxy, copies) in [
        (discord_proxy, stun_proxy, 2),
        (mapped_proxy, mapped_proxy, 1),
    ] {
        let (discord, discord_peer) = discord_copies(discord_proxy, &origin, copies).await;
        let (stun, stun_peer) = stun_copies(stun_proxy, &origin, copies).await;
        assert_ne!(discord_peer, stun_peer);
        live_associations.extend([discord, stun]);
    }
    // A reply, rather than closure of the SOCKS control connection, must cancel the
    // remaining copy on each mapped branch.
    assert_no_scheduled_copy(&origin, QUIET).await;
    drop(live_associations);
}

fn budget_config(
    origin_addr: SocketAddr,
    stun_proxy: SocketAddr,
    discord_proxy: SocketAddr,
    controller: SocketAddr,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "capped-stun": {"strategy": "stun_binding_repeat", "repeat_copies": 2,
                           "max_repeat_payload_bytes": 20},
            "short-discord": {"strategy": "discord_discovery_repeat", "repeat_copies": 2,
                              "repeat_delay_ms": REPEAT_DELAY_MS, "repeat_window_ms": 20},
        }}},
        {"client_group": "stun-direct", "client_chain": "direct", "anti_dpi": "capped-stun"},
        {"client_group": "discord-map", "client_chain": "direct", "anti_dpi": {
            "udp": {"discord": "short-discord", "unmatched": "reject"}
        }},
        {"clash_api_address": controller, "secret": SECRET, "connection_notes": true},
        local_udp_listener(stun_proxy, origin_addr, "stun-direct"),
        local_udp_listener(discord_proxy, origin_addr, "discord-map"),
    ])
}

async fn check_budget(
    origin: UdpSocket,
    stun_proxy: SocketAddr,
    discord_proxy: SocketAddr,
    controller: SocketAddr,
) {
    let (_stun_control, stun_peer) = stun_budget(stun_proxy, &origin, controller).await;
    let (_discord_control, discord_peer) = discord_budget(discord_proxy, &origin, controller).await;
    assert_ne!(stun_peer, discord_peer);
    assert_no_scheduled_copy(&origin, QUIET).await;
}

async fn stun_budget(
    stun_proxy: SocketAddr,
    origin: &UdpSocket,
    controller: SocketAddr,
) -> (Socks5UdpAssociation, SocketAddr) {
    let stun = binding_packet(0x0001, b"stun-cap-one");
    let next_stun = binding_packet(0x0001, b"stun-cap-two");
    budgeted_association(
        (stun_proxy, origin),
        (&stun, &next_stun),
        1,
        (
            controller,
            "anti_dpi strategy=stun_binding_repeat event=repeat_skipped reason=payload_budget",
        ),
        binding_success,
    )
    .await
}

async fn discord_budget(
    discord_proxy: SocketAddr,
    origin: &UdpSocket,
    controller: SocketAddr,
) -> (Socks5UdpAssociation, SocketAddr) {
    let discord = voice_ip_discovery_request();
    let mut next_discord = discord;
    next_discord[4..8].copy_from_slice(&(DISCOVERY_SSRC + 1).to_be_bytes());
    budgeted_association(
        (discord_proxy, origin),
        (&discord, &next_discord),
        0,
        (
            controller,
            "anti_dpi strategy=discord_discovery_repeat event=repeat_skipped reason=deadline",
        ),
        voice_ip_discovery_response,
    )
    .await
}

async fn discord_copies(
    discord_proxy: SocketAddr,
    origin: &UdpSocket,
    copies: usize,
) -> (Socks5UdpAssociation, SocketAddr) {
    let discord = associate(discord_proxy).await;
    let mut request = voice_ip_discovery_request();
    request[4..8].copy_from_slice(&(DISCOVERY_SSRC + copies as u32).to_be_bytes());
    let discord_peer = paced_exchange(
        (&discord, origin),
        &request,
        (copies, DISCORD_MIN_GAP),
        ready(()),
        voice_ip_discovery_response,
    )
    .await;
    (discord, discord_peer)
}

async fn stun_copies(
    stun_proxy: SocketAddr,
    origin: &UdpSocket,
    copies: usize,
) -> (Socks5UdpAssociation, SocketAddr) {
    let stun = associate(stun_proxy).await;
    let request = binding_packet(0x0001, &[copies as u8; 12]);
    let stun_peer = paced_exchange(
        (&stun, origin),
        &request,
        (copies, MIN_OBSERVED_GAP),
        ready(()),
        binding_success,
    )
    .await;
    (stun, stun_peer)
}

async fn associate(proxy: SocketAddr) -> Socks5UdpAssociation {
    Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
        .await
        .unwrap()
}

async fn wait_for_budget_note(
    origin: &UdpSocket,
    association: &Socks5UdpAssociation,
    expected_note: (SocketAddr, &str),
) {
    assert_no_scheduled_copy(origin, QUIET).await;
    assert_repeat_note(expected_note.0, association, expected_note.1).await;
}
