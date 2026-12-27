use super::*;

pub(super) async fn validate_requests() {
    let [baseline, strategy] = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let baseline_addr = baseline.local_addr().unwrap();
    let strategy_addr = strategy.local_addr().unwrap();
    let target = "https://protected.test/";
    invalid_pairs(target, baseline_addr, strategy_addr).await;
    invalid_timeouts(target, baseline_addr, strategy_addr).await;

    let unspecified = SocketAddr::from((Ipv4Addr::UNSPECIFIED, baseline_addr.port()));
    invalid_singles(target, baseline_addr, unspecified).await;
    invalid_single_timeout(target, baseline_addr).await;
    invalid_single_discord(baseline_addr, unspecified).await;
    assert_no_connections(&baseline, &strategy).await;
}

async fn invalid_pairs(
    target: &str,
    baseline_addr: std::net::SocketAddr,
    strategy_addr: std::net::SocketAddr,
) {
    for (target, candidate) in [
        ("http://protected.test/", strategy_addr),
        ("https://test@protected.test/", strategy_addr),
        ("https://protected.test:0/", strategy_addr),
        ("https://-protected.test/", strategy_addr),
        (target, baseline_addr),
        (target, SocketAddr::new(strategy_addr.ip(), 0)),
        (
            target,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, strategy_addr.port())),
        ),
    ] {
        assert_invalid_pair(target, baseline_addr, candidate).await;
    }
}

async fn invalid_timeouts(
    target: &str,
    baseline_addr: std::net::SocketAddr,
    strategy_addr: std::net::SocketAddr,
) {
    for duration in [Duration::ZERO, Duration::from_millis(30_001)] {
        let error = timeout(
            Duration::from_secs(2),
            compare_with_timeout(request(target, baseline_addr, strategy_addr), duration),
        )
        .await
        .expect("invalid timeout did not fail in preflight")
        .expect_err("invalid timeout was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        invalid_discord_timeout(baseline_addr, strategy_addr, duration).await;
    }
}

async fn invalid_singles(
    target: &str,
    baseline_addr: std::net::SocketAddr,
    unspecified: std::net::SocketAddr,
) {
    let zero_port = SocketAddr::new(baseline_addr.ip(), 0);
    for (target, socks, transport) in [
        ("http://protected.test/", baseline_addr, Transport::Https),
        ("https://protected.test:0/", baseline_addr, Transport::Http2),
        ("https://-protected.test/", baseline_addr, Transport::Http3),
        (target, zero_port, Transport::Https),
        (target, unspecified, Transport::Http3),
    ] {
        let error = timeout(
            Duration::from_secs(2),
            probe(single(target, socks, transport)),
        )
        .await
        .expect("invalid single probe did not fail in preflight")
        .expect_err("invalid single probe was accepted");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}

async fn invalid_single_timeout(target: &str, baseline_addr: std::net::SocketAddr) {
    let error = probe_with_timeout(
        single(target, baseline_addr, Transport::Http3),
        Duration::ZERO,
    )
    .await
    .expect_err("invalid single probe timeout was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

async fn invalid_single_discord(
    baseline_addr: std::net::SocketAddr,
    unspecified: std::net::SocketAddr,
) {
    let error = timeout(
        Duration::from_secs(2),
        probe_discord_discovery(SingleDiscordDiscoveryProbeRequest {
            target: baseline_addr,
            ssrc: DISCOVERY_SSRC,
            socks: unspecified,
        }),
    )
    .await
    .expect("invalid Discord single probe did not fail in preflight")
    .expect_err("invalid Discord single probe was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

async fn assert_no_connections(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
) {
    let connected = timeout(QUIET_WINDOW, async {
        tokio::select! {
            _ = baseline.accept() => "baseline",
            _ = strategy.accept() => "strategy",
        }
    })
    .await;
    assert!(
        connected.is_err(),
        "invalid request opened a route: {connected:?}"
    );
}

fn request(target: &str, baseline_addr: SocketAddr, strategy: SocketAddr) -> ProbeRequest<'_> {
    ProbeRequest {
        target,
        baseline: baseline_addr,
        strategy,
        transport: Transport::Https,
        get_body: false,
        ca_pem: None,
    }
}

fn single(target: &str, socks: SocketAddr, transport: Transport) -> SingleProbeRequest<'_> {
    SingleProbeRequest {
        target,
        socks,
        transport,
        get_body: false,
        ca_pem: None,
    }
}

async fn invalid_discord_timeout(
    baseline_addr: std::net::SocketAddr,
    strategy_addr: std::net::SocketAddr,
    duration: std::time::Duration,
) {
    let error = timeout(
        Duration::from_secs(2),
        compare_discord_discovery_with_timeout(
            DiscordDiscoveryProbeRequest {
                target: baseline_addr,
                ssrc: DISCOVERY_SSRC,
                baseline: baseline_addr,
                strategy: strategy_addr,
            },
            duration,
        ),
    )
    .await
    .expect("invalid Discord timeout did not fail in preflight")
    .expect_err("invalid Discord timeout was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

async fn assert_invalid_pair(
    target: &str,
    baseline_addr: std::net::SocketAddr,
    candidate: std::net::SocketAddr,
) {
    let error = timeout(
        Duration::from_secs(2),
        compare(request(target, baseline_addr, candidate)),
    )
    .await
    .expect("invalid request did not fail in preflight")
    .expect_err("invalid request was accepted");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}
