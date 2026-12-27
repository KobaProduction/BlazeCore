use super::*;

pub(super) async fn retain() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let fallback_addr = fallback.local_addr().unwrap();
    let proxy_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = proxy_reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = decision_config(proxy, controller, origin_addr, fallback_addr);
    let (_directory, _proxy) =
        start_atomic(&config, [proxy_reservation, controller_reservation]).await;
    check_diagnostics(controller).await;

    timeout(
        Duration::from_secs(12),
        check_retained_decisions(proxy, &origin, &fallback, controller),
    )
    .await
    .expect("UDP protocol profile exchanges did not finish");
}

async fn check_diagnostics(controller: std::net::SocketAddr) {
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&rules_snapshot(controller).await),
        expected_plans()
    );
}

async fn assert_udp_profile_rejects(
    proxy: SocketAddr,
    (origin, fallback): (&UdpSocket, &UdpSocket),
    host: &str,
    first: &[u8],
    initial: &[u8],
) {
    let association = opens(proxy).await;
    let destination = SocksDestination::Hostname(host.into(), 443);
    let healthy = SocksDestination::Hostname("fallback.test".into(), 443);

    for bytes in [first, initial] {
        let packet = encode_udp_datagram(&destination, bytes).unwrap();
        association
            .socket()
            .send_to(&packet, association.relay_addr())
            .await
            .unwrap();

        // The rejected destination must stay silent while another destination
        // on this same SOCKS association continues to send and receive.
        exchange_to(&association, fallback, healthy.clone(), b"healthy UDP", 1).await;
        tokio::join!(no_extra_copy(origin), no_extra_copy(fallback));
    }
}

fn decision_config(
    proxy: std::net::SocketAddr,
    controller: std::net::SocketAddr,
    origin_addr: std::net::SocketAddr,
    fallback_addr: std::net::SocketAddr,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "quic-repeat": {"strategy": "quic_initial_repeat"},
            "voice-repeat": {"strategy": "discord_discovery_repeat", "repeat_copies": 2},
        }}},
        both_group(),
        strict_group(),
        {"client_group": "default-quic", "client_chain": "direct", "anti_dpi": {"udp": {
            "quic": "quic-repeat",
        }}},
        allow_group(),
        reject_group(),
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": decision_rules(origin_addr,fallback_addr),
        },
    ])
}

fn decision_rules(origin_addr: std::net::SocketAddr, fallback_addr: std::net::SocketAddr) -> Value {
    json!([
        {"conditions": {"domain": [PROTECTED]}, "client_chain": "both",
         "override_address": origin_addr},
        {"conditions": {"domain": [STRICT]}, "client_chain": "strict-quic",
         "override_address": origin_addr},
        {"conditions": {"domain": [ORDINARY]}, "client_chain": "default-quic",
         "override_address": origin_addr},
        {"conditions": {"domain": [EXPLICIT_PASS]}, "client_chain": "explicit-pass",
         "override_address": origin_addr},
        {"conditions": {"domain": [EXPLICIT_REJECT]}, "client_chain": "explicit-reject",
         "override_address": origin_addr},
        {"conditions": {"domain": [STRICT, EXPLICIT_PASS, EXPLICIT_REJECT, "fallback.test"]},
         "client_chain": "direct", "override_address": fallback_addr},
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

fn both_group() -> Value {
    json!({"client_group": "both", "client_chain": "direct", "anti_dpi": {"udp": {
        "quic": "quic-repeat", "discord": "voice-repeat", "unmatched": "reject",
    }}})
}

fn strict_group() -> Value {
    json!({"client_group": "strict-quic", "client_chain": "direct", "anti_dpi": {"udp": {
        "quic": "quic-repeat", "unmatched": "reject",
    }}})
}

fn allow_group() -> Value {
    json!({"client_group": "explicit-pass", "client_chain": "direct", "anti_dpi": {"udp": {
        "quic": "quic-repeat", "discord": {"action": "pass"}, "unmatched": "reject",
    }}})
}

fn reject_group() -> Value {
    json!({"client_group": "explicit-reject", "client_chain": "direct", "anti_dpi": {"udp": {
        "quic": "quic-repeat", "discord": {"action": "reject"}, "unmatched": "pass",
    }}})
}

const STRICT: &str = "strict.test";
const EXPLICIT_PASS: &str = "explicit-pass.test";
const EXPLICIT_REJECT: &str = "explicit-reject.test";

async fn quic_first(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    initial: &[u8],
    discovery: &[u8; 74],
) -> Socks5UdpAssociation {
    let protected = SocksDestination::Hostname(PROTECTED.into(), 443);
    let quic = opens(proxy).await;
    let quic_peer = exchange_to(&quic, origin, protected.clone(), initial, 2).await;
    no_extra_copy(origin).await;
    assert_eq!(
        exchange_to(&quic, origin, protected.clone(), discovery, 1).await,
        quic_peer
    );
    no_extra_copy(origin).await;
    quic
}

async fn discord_first(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    initial: &[u8],
    discovery: &[u8; 74],
) -> Socks5UdpAssociation {
    let protected = SocksDestination::Hostname(PROTECTED.into(), 443);

    let discord = opens(proxy).await;
    let (reply, (discord_peer, expected)) = tokio::join!(
        discord.send_to_with_timeout(protected.clone(), discovery, Duration::from_secs(3)),
        discovery_response(origin, discovery)
    );
    assert_eq!(reply.unwrap(), expected.as_slice());
    no_extra_copy(origin).await;
    assert_eq!(
        exchange_to(&discord, origin, protected, initial, 1).await,
        discord_peer
    );
    no_extra_copy(origin).await;
    discord
}

async fn explicit_pass(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    initial: &[u8],
    discovery: &[u8; 74],
) -> [Socks5UdpAssociation; 2] {
    let explicit = SocksDestination::Hostname(EXPLICIT_PASS.into(), 443);
    let first_discovery = opens(proxy).await;
    let peer = exchange_to(&first_discovery, origin, explicit.clone(), discovery, 1).await;
    assert_eq!(
        exchange_to(&first_discovery, origin, explicit.clone(), initial, 1).await,
        peer
    );
    no_extra_copy(origin).await;
    let first_quic = opens(proxy).await;
    exchange_to(&first_quic, origin, explicit, initial, 2).await;
    no_extra_copy(origin).await;
    [first_discovery, first_quic]
}

async fn explicit_reject(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    initial: &[u8],
    discovery: &[u8; 74],
) -> [Socks5UdpAssociation; 2] {
    let explicit = SocksDestination::Hostname(EXPLICIT_REJECT.into(), 443);
    let first_opaque = opens(proxy).await;
    let peer = exchange_to(&first_opaque, origin, explicit.clone(), b"opaque UDP", 1).await;
    for packet in [discovery.as_slice(), initial] {
        assert_eq!(
            exchange_to(&first_opaque, origin, explicit.clone(), packet, 1).await,
            peer
        );
    }
    no_extra_copy(origin).await;
    let first_quic = opens(proxy).await;
    exchange_to(&first_quic, origin, explicit, initial, 2).await;
    no_extra_copy(origin).await;
    [first_opaque, first_quic]
}

async fn verify_rejections(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    fallback: &tokio::net::UdpSocket,
    controller: std::net::SocketAddr,
    (initial, discovery): (&[u8], &[u8; 74]),
) {
    for (index, (host, first)) in [
        (STRICT, discovery.as_slice()),
        (STRICT, b"opaque UDP"),
        (EXPLICIT_PASS, b"opaque UDP"),
        (EXPLICIT_REJECT, discovery.as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        assert_udp_profile_rejects(proxy, (origin, fallback), host, first, initial).await;
        assert_eq!(
            anti_dpi_rejection_totals(controller).await,
            Some(json!({"tcpFlows": 0, "udpDestinations": index + 1}))
        );
    }
}

async fn ordinary_pass(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    controller: std::net::SocketAddr,
    initial: &[u8],
) {
    let ordinary = SocksDestination::Hostname(ORDINARY.into(), 443);
    let pass = opens(proxy).await;
    let peer = exchange_to(&pass, origin, ordinary.clone(), b"opaque UDP", 1).await;
    no_extra_copy(origin).await;
    assert_eq!(exchange_to(&pass, origin, ordinary, initial, 1).await, peer);
    no_extra_copy(origin).await;
    assert_eq!(
        anti_dpi_rejection_totals(controller).await,
        Some(json!({"tcpFlows": 0, "udpDestinations": 4}))
    );
}

async fn check_retained_decisions(
    proxy: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
    fallback: &tokio::net::UdpSocket,
    controller: std::net::SocketAddr,
) {
    let initial = quinn_initial().await;
    let discovery = voice_ip_discovery_request();
    let _quic_first = quic_first(proxy, origin, &initial, &discovery).await;
    let _discord_first = discord_first(proxy, origin, &initial, &discovery).await;
    let _explicit_pass = explicit_pass(proxy, origin, &initial, &discovery).await;
    let _explicit_reject = explicit_reject(proxy, origin, &initial, &discovery).await;

    assert!(anti_dpi_rejection_totals(controller).await.is_none());
    verify_rejections(proxy, origin, fallback, controller, (&initial, &discovery)).await;
    ordinary_pass(proxy, origin, controller, &initial).await;
}

async fn discovery_response(origin: &UdpSocket, discovery: &[u8; 74]) -> (SocketAddr, [u8; 74]) {
    let bytes = discovery.as_slice();
    let peer = receive_datagrams(origin, [bytes, bytes, bytes]).await;
    let response = voice_ip_discovery_response(discovery, peer);
    origin.send_to(&response, peer).await.unwrap();
    (peer, response)
}

fn expected_plans() -> [Option<Value>; 7] {
    [
        Some(json!({"udp_protocols": {
            "quic": "quic_initial_repeat", "discord": "discord_discovery_repeat",
            "unmatched": "reject",
        }})),
        Some(json!({"udp_protocols": {"quic": "quic_initial_repeat", "unmatched": "reject"}})),
        Some(json!({"udp_protocols": {"quic": "quic_initial_repeat"}})),
        Some(json!({"udp_protocols": {
            "quic": "quic_initial_repeat", "discord": {"action": "pass"}, "unmatched": "reject",
        }})),
        Some(json!({"udp_protocols": {
            "quic": "quic_initial_repeat", "discord": {"action": "reject"},
        }})),
        None,
        None,
    ]
}
