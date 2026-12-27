use super::control::router_control_scenario;
use super::*;
async fn same_server_scenario(fixture: &mut Fixture) {
    // B is the first source, so this cannot depend on an earlier A->B flow.
    for packet in packets("10.20.0.8", "10.10.0.7", "fd20::8", "fd10::7") {
        fixture
            .deliver(B, A, &packet, "unsolicited same-server B->A packet")
            .await;
    }
    for packet in packets("10.10.0.7", "10.20.0.8", "fd10::7", "fd20::8") {
        fixture
            .deliver(A, B, &packet, "same-server A->B packet changed")
            .await;
    }
    reject_invalid_routes(fixture).await;
}

fn spoofed() -> [Vec<u8>; 2] {
    // A is authenticated, but is not authorized to originate B's LAN addresses.
    [
        ipv4(
            "10.20.0.7",
            "10.20.0.8",
            253,
            0,
            b"spoofed authenticated peer",
        ),
        ipv6(
            "fd20::7",
            "fd20::8",
            253,
            b"spoofed authenticated IPv6 peer",
        ),
    ]
}
fn blocked() -> [Vec<u8>; 4] {
    [
        ipv4(
            "10.10.0.7",
            "10.20.0.99",
            253,
            0,
            b"blocked IPv4 LAN target",
        ),
        ipv6("fd10::7", "fd20::99", 253, b"blocked IPv6 LAN target"),
        ipv4("10.10.0.7", "192.0.2.9", 253, 0, b"no IPv4 site route"),
        ipv6("fd10::7", "2001:db8:ffff::9", 253, b"no IPv6 site route"),
    ]
}
fn malformed() -> [Vec<u8>; 2] {
    let mut invalid_ihl = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[1; 16]);
    invalid_ihl[0] = 0x44;
    invalid_ihl[10..12].fill(0);
    let checksum = reference_checksum(&invalid_ihl[..16]);
    invalid_ihl[10..12].copy_from_slice(&checksum.to_be_bytes());
    let mut invalid_length = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[1; 16]);
    invalid_length[2..4].copy_from_slice(&23u16.to_be_bytes());
    invalid_length[10..12].fill(0);
    let checksum = reference_checksum(&invalid_length[..24]);
    invalid_length[10..12].copy_from_slice(&checksum.to_be_bytes());
    [invalid_ihl, invalid_length]
}
async fn reject_invalid_routes(fixture: &mut Fixture) {
    for packet in spoofed().into_iter().chain(blocked()).chain(malformed()) {
        fixture.peers[A].send(&packet).await;
    }
    check_barrier(fixture).await;
}
async fn check_barrier(fixture: &mut Fixture) {
    // A positive barrier proves that the crypto/runtime is still forwarding.
    let barrier = ipv4("10.10.0.7", "10.20.0.8", 253, 0, b"after rejected packets");
    fixture
        .deliver(
            A,
            B,
            &barrier,
            "rejected packet reached peer B before barrier",
        )
        .await;
    fixture.peers[B]
        .expect_quiet("rejected packet reached peer B after barrier")
        .await;
    if fixture.peers.len() > UPSTREAM {
        fixture.peers[UPSTREAM]
            .expect_quiet("no-route packet escaped through upstream /0")
            .await;
    }
}

async fn unsolicited_upstream(fixture: &mut Fixture) {
    let packet = icmp6("2001:db8:feed::9", "fd10::7");
    // The hub initiates only a keepalive handshake, never an IP flow. The
    // remote learns its ephemeral outer endpoint from that handshake. Retry
    // the first unsolicited packet until that authenticated endpoint exists.
    let expected = after_one_router(&packet);
    for _ in 0..5 {
        fixture.peers[UPSTREAM].send(&packet).await;
        if let Some(received) = fixture.peers[A].receive(Duration::from_secs(1)).await {
            assert_eq!(received, expected, "unsolicited upstream packet changed");
            return drain_duplicates(fixture, &expected).await;
        }
    }
    panic!("unsolicited upstream IPv6 traffic requires a prior forward flow");
}

async fn drain_duplicates(fixture: &mut Fixture, expected: &[u8]) {
    // An implementation may queue the initial packet while handshaking.
    while let Some(duplicate) = fixture.peers[A].receive(QUIET).await {
        assert_eq!(
            duplicate, expected,
            "unexpected packet after upstream handshake"
        );
    }
}
async fn matrix_scenario(fixture: &mut Fixture) {
    unsolicited_upstream(fixture).await;
    // Site FIB and explicit /0 client egress must coexist on one running hub.
    same_server_scenario(fixture).await;
    client_egress(fixture).await;
    for packet in packets("198.51.100.10", "10.20.0.8", "2001:db8:feed::10", "fd20::8") {
        fixture
            .deliver(
                UPSTREAM,
                B,
                &packet,
                "unsolicited upstream packet to LAN B changed",
            )
            .await;
    }
    router_control_scenario(fixture).await;
}
async fn client_egress(fixture: &mut Fixture) {
    for packet in packets("10.10.0.7", "198.51.100.9", "fd10::7", "2001:db8:feed::9") {
        fixture
            .deliver(
                A,
                UPSTREAM,
                &packet,
                "explicit upstream egress packet changed",
            )
            .await;
        fixture.peers[B]
            .expect_quiet("upstream packet leaked into LAN peer B")
            .await;
    }
}
async fn check_case(ingress: WireguardProvider, egress: Option<WireguardProvider>) {
    let mut fixture = Fixture::start(ingress, egress, None).await;
    let result = AssertUnwindSafe(async {
        if egress.is_some() {
            matrix_scenario(&mut fixture).await;
        } else {
            same_server_scenario(&mut fixture).await;
        }
    })
    .catch_unwind()
    .await;
    fixture.stop().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
async fn raw_wireguard_to_wireguard_preserves_lan_and_default_routes() {
    check_case(GotaTun, Some(GotaTun)).await;
}

#[tokio::test]
async fn raw_wireguard_to_amnezia_preserves_lan_and_default_routes() {
    check_case(GotaTun, Some(AwgTun)).await;
}

#[tokio::test]
async fn raw_amnezia_to_wireguard_preserves_lan_and_default_routes() {
    check_case(AwgTun, Some(GotaTun)).await;
}

#[tokio::test]
async fn raw_amnezia_to_amnezia_preserves_lan_and_default_routes() {
    check_case(AwgTun, Some(AwgTun)).await;
}

#[tokio::test]
async fn raw_wireguard_same_port_routes_unsolicited_lan_packets_and_rejects_spoofing() {
    check_case(GotaTun, None).await;
}

#[tokio::test]
async fn raw_amnezia_same_port_routes_unsolicited_lan_packets_and_rejects_spoofing() {
    check_case(AwgTun, None).await;
}
