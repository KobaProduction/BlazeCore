use super::*;

pub(super) async fn bound_inspection() {
    let payload = [HEAD, b"body"].concat();
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| bounds_config(proxy, controller, &gateway, &fallback)).await;
    assert_max_bytes(controller).await;

    check_tcp_exchange(proxy, &gateway, ORDINARY, &payload, &payload).await;
    assert!(anti_dpi_rejection_totals(controller).await.is_none());
    check_limit_rejection(proxy, &gateway, &fallback, &payload).await;
    assert_tcp_rejections(controller, 1, 0).await;
}

async fn assert_max_bytes(controller: SocketAddr) {
    let plan = |max_bytes| {
        Some(json!({
            "tcp_protocols": {"tls": "tls_record_split", "http": {"action": "pass"}, "unmatched": "reject"},
            "tcp_inspection_max_bytes": max_bytes,
        }))
    };
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [plan(HEAD.len() - 1), plan(HEAD.len()), None]
    );
}

async fn check_limit_rejection(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
    payload: &[u8],
) {
    timeout(TIMEOUT, async {
        let (mut client, accepted) =
            tokio::join!(socks_connection(proxy, PROTECTED), gateway.accept());
        let (mut upstream, _) = accepted.unwrap();
        client.write_all(payload).await.unwrap();
        tokio::join!(
            assert_tcp_closed_without_bytes(&mut upstream, "selected origin"),
            assert_tcp_closed_without_bytes(&mut client, "SOCKS client"),
        );
    })
    .await
    .expect("the strict policy did not close the flow when its HTTP head exceeded the byte limit");
    assert!(
        timeout(Duration::from_millis(150), fallback.accept())
            .await
            .is_err()
    );
}

pub(super) async fn reject_before_dial() {
    let (gateway, fallback) = dial_targets().await;
    let refused = reserve_refused();
    let (_stand, proxy, controller) = start_case(|proxy, controller| {
        before_dial_config(proxy, controller, &gateway, &fallback, &refused)
    })
    .await;
    assert_before_dial_plan(controller).await;

    timeout(TIMEOUT, async {
        let _rejected = reject_unknown(proxy, &gateway).await;
        let (_allowed, _upstream) = permit_complete_header(proxy, &gateway).await;

        // Darwin times out on TCP ports bound by a socket that has not started listening.
        #[cfg(target_os = "macos")]
        drop(refused);
        check_dial_failure(proxy, &fallback).await;
    })
    .await
    .expect("the before-dial SOCKS exchanges did not complete");
    assert_tcp_rejections(controller, 1, 0).await;
}

async fn dial_targets() -> (TcpListener, TcpListener) {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    (gateway, fallback)
}

fn reserve_refused() -> tokio::net::TcpSocket {
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    refused
}

async fn assert_before_dial_plan(controller: SocketAddr) {
    let plan = Some(json!({
        "tcp_protocols": {"http": "http_host_case", "unmatched": "reject"},
        "tcp_reject_before_dial": true,
        "tcp_inspection_timeout_ms": 300,
        "tcp_inspection_max_bytes": REQUEST.len(),
    }));
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [plan.clone(), plan, None]
    );
}

pub(super) async fn reject_after_timeout() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| timeout_config(proxy, controller, &gateway, &fallback))
            .await;

    let partial = &REQUEST[..REQUEST.len() - 2];
    let check_rejection = reject_incomplete(proxy, controller, partial);
    timeout(TIMEOUT, async {
        tokio::select! {
            biased;
            _result = gateway.accept() => panic!("rejection reached the selected origin: {_result:?}"),
            _result = fallback.accept() => panic!("rejection reached the fallback origin: {_result:?}"),
            () = check_rejection => {}
        }
    })
    .await
    .expect("the SOCKS clients did not close during inspection");

    check_tcp_exchange(proxy, &gateway, PROTECTED, REQUEST, PREPARED).await;
}

const HEAD: &[u8] = b"POST / HTTP/1.1\r\nHost: protected.test\r\nContent-Length: 4\r\n\r\n";
const REFUSED: &str = "before-dial-refused.test";
const UNKNOWN: &[u8] = b"\x00opaque prefix\xff";
const INSPECTION_MS: u64 = 200;

fn bounds_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls-profile": {"strategy": "tls_record_split", "record_split_offsets": [4]},
        }}},
        direct("short-direct", HEAD.len() - 1),
        direct("exact-direct", HEAD.len()),
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "short-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "exact-direct", "override_address": gateway.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "client_chain": "direct",
                 "override_address": fallback.local_addr().unwrap()},
            ],
        },
    ])
}

fn before_dial_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
    refused: &tokio::net::TcpSocket,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "before-dial", "client_chain": "direct",
         "anti_dpi": {"tcp": {"http": "http-profile", "unmatched": "reject"}},
         "tcp_reject_before_dial": true, "tcp_inspection_timeout_ms": 300,
         "tcp_inspection_max_bytes": REQUEST.len()},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"domain": [PROTECTED]}, "client_chain": "before-dial",
             "override_address": gateway.local_addr().unwrap()},
            {"conditions": {"domain": [REFUSED]}, "client_chain": "before-dial",
             "override_address": refused.local_addr().unwrap()},
            {"conditions": {"any_destination": true}, "client_chain": "direct",
             "override_address": fallback.local_addr().unwrap()},
        ]},
    ])
}

fn timeout_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    gateway: &tokio::net::TcpListener,
    fallback: &tokio::net::TcpListener,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "http-profile": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "before-dial", "client_chain": "direct",
         "anti_dpi": {"tcp": {"http": "http-profile", "unmatched": "reject"}},
         "tcp_reject_before_dial": true, "tcp_inspection_timeout_ms": INSPECTION_MS},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"domain": [PROTECTED]}, "client_chain": "before-dial",
             "override_address": gateway.local_addr().unwrap()},
            {"conditions": {"any_destination": true}, "client_chain": "direct",
             "override_address": fallback.local_addr().unwrap()},
        ]},
    ])
}

fn direct(group: &str, max_bytes: usize) -> Value {
    json!({
        "client_group": group, "client_chain": "direct", "tcp_inspection_max_bytes": max_bytes,
        "anti_dpi": {"tcp": {"tls": "tls-profile", "http": {"action": "pass"}, "unmatched": "reject"}},
    })
}

async fn reject_unknown(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
) -> tokio::net::TcpStream {
    let mut rejected = socks_connection(proxy, PROTECTED).await;
    rejected.write_all(UNKNOWN).await.unwrap();
    assert_tcp_closed_without_bytes(&mut rejected, "rejected SOCKS client").await;
    assert!(
        timeout(Duration::from_millis(100), gateway.accept())
            .await
            .is_err(),
        "the rejected stream dialed the selected origin"
    );
    rejected
}

async fn permit_complete_header(
    proxy: SocketAddr,
    gateway: &tokio::net::TcpListener,
) -> (TcpStream, TcpStream) {
    let mut allowed = socks_connection(proxy, PROTECTED).await;
    let (prefix, rest) = REQUEST.split_at(REQUEST.len() - 2);
    allowed.write_all(prefix).await.unwrap();
    assert_gateway_idle(gateway).await;
    allowed.write_all(rest).await.unwrap();
    let (mut upstream, _) = gateway.accept().await.unwrap();
    let mut request = vec![0; PREPARED.len()];
    upstream.read_exact(&mut request).await.unwrap();
    assert_eq!(request.as_slice(), PREPARED);
    upstream.write_all(b"ok").await.unwrap();
    let mut response = [0; 2];
    allowed.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ok");
    (allowed, upstream)
}

async fn check_dial_failure(proxy: SocketAddr, fallback: &tokio::net::TcpListener) {
    let mut failed = socks_connection(proxy, REFUSED).await;
    failed.write_all(REQUEST).await.unwrap();
    assert_tcp_closed_without_bytes(&mut failed, "SOCKS client after dial failure").await;
    assert!(
        timeout(Duration::from_millis(100), fallback.accept())
            .await
            .is_err(),
        "a rejected or failed stream dialed the later rule"
    );
}

async fn reject_incomplete(proxy: SocketAddr, controller: SocketAddr, partial: &[u8]) {
    check_inspection_timeouts(proxy, partial).await;

    let mut client = socks_connection(proxy, PROTECTED).await;
    client.write_all(partial).await.unwrap();
    client.shutdown().await.unwrap();
    assert_tcp_closed_without_bytes(&mut client, "partial HTTP client after FIN").await;
    assert_tcp_rejections(controller, 3, 0).await;
}

async fn check_inspection_timeouts(proxy: SocketAddr, partial: &[u8]) {
    for (scenario, prefix) in [
        ("idle SOCKS client", &[][..]),
        ("partial HTTP client", partial),
    ] {
        // Start before ACK so test-client scheduling cannot shorten the observed wait.
        let started = tokio::time::Instant::now();
        let mut client = socks_connection(proxy, PROTECTED).await;
        client.write_all(prefix).await.unwrap();
        assert_tcp_closed_without_bytes(&mut client, scenario).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(INSPECTION_MS - 50),
            "{scenario} closed early after {elapsed:?}"
        );
    }
}

async fn assert_gateway_idle(gateway: &tokio::net::TcpListener) {
    assert!(
        timeout(Duration::from_millis(25), gateway.accept())
            .await
            .is_err(),
        "the origin was dialed before the HTTP head was complete"
    );
}
