use super::*;

pub(super) async fn select_profile() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| protocol_config(proxy, controller, &gateway)).await;
    assert_protocol_profiles(controller).await;

    let request = b"GET / HTTP/1.1\r\nHost:\t ordinary.test:8080 \t\r\n\r\n";
    let expected = b"GET / HTTP/1.1\r\nhOsT:ordinary.test:8080\r\n\r\n";
    check_tcp_exchange(proxy, &gateway, PROTECTED, request, expected).await;
    let opaque = b"\0opaque TCP\xff";
    check_tcp_exchange(proxy, &gateway, PROTECTED, opaque, opaque).await;
    check_tls_split(proxy, &gateway, &tls_origin).await;
}

async fn assert_protocol_profiles(controller: SocketAddr) {
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "http": "http_host_case"}})),
            Some(json!({"tcp": "http_host_case"})),
            None,
        ]
    );
}

async fn check_tls_split(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
    tls_origin: &tokio::net::TcpListener,
) {
    let (connector, acceptor, _) = tls_pair_with_options(false, Some(48));
    let ((), first_record, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy, PROTECTED, &connector),
            relay_tls_record(gateway, tls_origin.local_addr().unwrap(), false),
            serve_https(tls_origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS without SNI did not complete through the named Direct outbound");
    assert_eq!(
        first_record, 4,
        "the validated TLS branch did not split the first record"
    );
}

pub(super) async fn reject_unmatched() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| rejection_config(proxy, controller, &gateway, &fallback))
            .await;
    assert_strict_profiles(controller).await;
    check_strict_rules(proxy, controller, &gateway).await;
    reject_routed(proxy, controller).await;
    let quiet = Duration::from_millis(150);
    assert_origins_quiet(&gateway, &fallback, quiet).await;
    check_passthrough(proxy, &gateway, &fallback).await;
    check_tls_rules(proxy, &gateway, &tls_origin).await;
    assert!(timeout(quiet, fallback.accept()).await.is_err());
    assert_tcp_rejections(controller, 4, 1).await;
}

async fn assert_strict_profiles(controller: SocketAddr) {
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "unmatched": "reject"}})),
            Some(json!({"tcp_protocols": {"tls": "tls_record_split", "unmatched": "reject"}})),
            Some(json!({"tcp_protocols": {"tls": "tls_record_split"}})),
            Some(json!({"tcp_protocols": {
                "tls": "tls_record_split", "http": {"action": "pass"}, "unmatched": "reject",
            }})),
            Some(json!({"tcp_protocols": {
                "tls": {"action": "reject"}, "http": "http_host_case",
            }})),
            None,
        ]
    );
}

async fn check_strict_rules(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
) {
    check_tcp_exchange(proxy, gateway, ORDINARY, HTTP, HTTP).await;
    check_tcp_exchange(proxy, gateway, EXPLICIT_REJECT, REQUEST, PREPARED).await;
    check_tcp_exchange(proxy, gateway, EXPLICIT_REJECT, OPAQUE, OPAQUE).await;
    assert!(anti_dpi_rejection_totals(controller).await.is_none());
    for (index, (host, payload)) in [(PROTECTED, HTTP), (PROTECTED, OPAQUE), (ORDINARY, OPAQUE)]
        .into_iter()
        .enumerate()
    {
        timeout(TIMEOUT, close_unmatched(proxy, gateway, host, payload))
            .await
            .expect("the strict TCP profile did not close the unmatched flow");
        assert_tcp_rejections(controller, index + 1, 0).await;
    }
}

async fn reject_routed(proxy: SocketAddr, controller: SocketAddr) {
    timeout(TIMEOUT, async {
        let mut client = socks_connection(proxy, ROUTED_BY_PROTOCOL).await;
        client.write_all(HTTP).await.unwrap();
        assert_tcp_closed_without_bytes(&mut client, "protocol-routed SOCKS client").await;
    })
    .await
    .expect("the strict TCP profile did not reject the protocol-routed flow");
    assert_tcp_rejections(controller, 4, 0).await;
}

async fn assert_origins_quiet(
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
    quiet: std::time::Duration,
) {
    let (selected_accept, fallback_accept) = tokio::join!(
        timeout(quiet, gateway.accept()),
        timeout(quiet, fallback.accept()),
    );
    assert!(
        selected_accept.is_err(),
        "protocol-routed rejection dialed the selected origin"
    );
    assert!(
        fallback_accept.is_err(),
        "strict rejection used the later Direct rule"
    );
}

async fn check_passthrough(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
) {
    check_tcp_exchange(proxy, fallback, FALLBACK, OPAQUE, OPAQUE).await;
    for payload in [HTTP, OPAQUE] {
        check_tcp_exchange(proxy, gateway, DEFAULT_PASS, payload, payload).await;
    }
}

async fn check_tls_rules(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
    tls_origin: &tokio::net::TcpListener,
) {
    let (connector, acceptor, _) = tls_pair_with_options(false, Some(48));
    for host in [PROTECTED, ORDINARY] {
        let ((), first_record, ()) = timeout(Duration::from_secs(8), async {
            tokio::join!(
                request_https(proxy, host, &connector),
                relay_tls_record(gateway, tls_origin.local_addr().unwrap(), false),
                serve_https(tls_origin, &acceptor),
            )
        })
        .await
        .unwrap_or_else(|_| panic!("HTTPS without SNI did not complete through {host}"));
        assert_eq!(first_record, 4);
    }
    timeout(TIMEOUT, reject_tls(proxy, gateway, &connector))
        .await
        .expect("explicit TLS reject did not finish");
}

const DEFAULT_PASS: &str = "default-pass.test";
const EXPLICIT_REJECT: &str = "explicit-reject.test";
const FALLBACK: &str = "fallback.test";
const ROUTED_BY_PROTOCOL: &str = "route-by-protocol.test";
const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: protected.test\r\n\r\n";
const OPAQUE: &[u8] = b"\0unmatched TCP\xff";

fn protocol_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
) -> Value {
    json!([
        protocol_profiles(),
        {"client_group": "profiled-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "http": "http-profile"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "profiled-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "direct", "anti_dpi": "http-profile",
                 "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

fn rejection_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "strict-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "unmatched": "reject"}}},
        {"client_group": "pass-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile"}}},
        {"client_group": "explicit-pass-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": "tls-profile", "http": {"action": "pass"}, "unmatched": "reject"}}},
        {"client_group": "explicit-reject-direct", "client_chain": "direct",
         "anti_dpi": {"tcp": {"tls": {"action": "reject"}, "http": "http-profile", "unmatched": "pass"}}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": strict_rules(gateway,fallback),
        },
    ])
}

async fn close_unmatched(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
    host: &str,
    payload: &[u8],
) {
    let (mut client, accepted) = tokio::join!(socks_connection(proxy, host), gateway.accept());
    let (mut upstream, _) = accepted.unwrap();
    let send = async {
        client.write_all(payload).await.unwrap();
        assert_tcp_closed_without_bytes(&mut client, "SOCKS client").await;
    };
    tokio::join!(
        biased;
        assert_tcp_closed_without_bytes(&mut upstream, "selected origin"),
        send
    );
}

async fn reject_tls(proxy: SocketAddr, gateway: &TcpListener, connector: &TlsConnector) {
    let (client, accepted) =
        tokio::join!(socks_connection(proxy, EXPLICIT_REJECT), gateway.accept());
    let (mut upstream, _) = accepted.unwrap();
    let (handshake, ()) = tokio::join!(
        connector.connect(PROTECTED.try_into().unwrap(), client),
        assert_tcp_closed_without_bytes(&mut upstream, "explicit TLS reject origin"),
    );
    assert!(
        handshake.is_err(),
        "explicit TLS reject allowed the handshake"
    );
}

fn protocol_profiles() -> Value {
    json!({"global_settings": {"anti_dpi_profiles": {
        "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        "http-profile": {
            "strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true,
        },
    }}})
}

fn strict_rules(gateway: &TcpListener, fallback: &TcpListener) -> Value {
    json!([
        {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
         "client_chain": "strict-direct", "override_address": gateway.local_addr().unwrap()},
        {"conditions": {"all": [{"domain": [ROUTED_BY_PROTOCOL]}, {"protocol": ["tls", "http"]}]},
         "client_chain": "strict-direct", "override_address": gateway.local_addr().unwrap()},
        {"conditions": {"all": [{"network": "tcp"}, {"domain": [DEFAULT_PASS]}]},
         "client_chain": "pass-direct", "override_address": gateway.local_addr().unwrap()},
        {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
         "client_chain": "explicit-pass-direct", "override_address": gateway.local_addr().unwrap()},
        {"conditions": {"all": [{"network": "tcp"}, {"domain": [EXPLICIT_REJECT]}]},
         "client_chain": "explicit-reject-direct", "override_address": gateway.local_addr().unwrap()},
        {"conditions": {"any_destination": true}, "client_chain": "direct",
         "override_address": fallback.local_addr().unwrap()},
    ])
}
