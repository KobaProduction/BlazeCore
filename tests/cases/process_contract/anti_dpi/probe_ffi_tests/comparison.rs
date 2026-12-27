use super::*;

pub(super) async fn assert_comparison_success(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    origins: &[TcpListener; 2],
    tls: &TlsAcceptor,
    (strategy_front, strategy_socks): (TcpListener, SocketAddr),
) {
    let [baseline, strategy] = origins;
    let mut result = submit(worker, request, None);
    let held = hold_baseline(baseline, tls, &strategy_front, &mut result).await;
    let result = complete_comparison(
        held,
        result,
        strategy,
        tls,
        (strategy_front, strategy_socks),
    )
    .await;
    let report = comparison_report(result, "https");
    assert_https_sample(&report["baseline"]);
    assert_https_sample(&report["strategy"]);
    assert!(!report.to_string().contains(EXPECTED_BODY_PREFIX));
}

pub(super) async fn hold_baseline(
    baseline: &TcpListener,
    tls: &TlsAcceptor,
    strategy_front: &tokio::net::TcpListener,
    result: &mut oneshot::Receiver<ProbeOutcome>,
) -> TlsStream<TcpStream> {
    let held = timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            _ = strategy_front.accept() => panic!("strategy dialed before the baseline request"),
            _ = &mut *result => panic!("comparison returned before the baseline request"),
            _held = accept_held_https_request(baseline, tls) => _held,
        }
    })
    .await
    .expect("baseline did not receive its C ABI GET");
    tokio::select! {
        biased;
        _ = strategy_front.accept() => panic!("strategy dialed while the baseline response was held"),
        _ = &mut *result => panic!("comparison returned while the baseline response was held"),
        () = tokio::time::sleep(QUIET_WINDOW) => {},
    }
    held
}

pub(super) async fn complete_comparison(
    mut held: TlsStream<TcpStream>,
    result: oneshot::Receiver<ProbeOutcome>,
    strategy: &TcpListener,
    tls: &TlsAcceptor,
    (strategy_front, strategy_socks): (TcpListener, SocketAddr),
) -> ProbeOutcome {
    let response = held_response();
    let done = Notify::new();
    let (closed, forwarded_eof) = oneshot::channel();
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        held.write_all(response.as_bytes()).await.unwrap();
        held.flush().await.unwrap();
        tokio::join!(
            notify_probe_done(result, &done),
            serve_probe(strategy, tls, Some(EXPECTED_BODY_PREFIX.as_bytes()), &done),
            forward_control(strategy_front, strategy_socks, closed),
        )
    })
    .await
    .expect("the ordered C ABI comparison did not finish");
    forwarded_eof.await.unwrap();
    result.unwrap()
}

pub(super) fn held_response() -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{EXPECTED_BODY_PREFIX}",
        EXPECTED_BODY_PREFIX.len(),
    )
}

pub(super) async fn assert_gateway_comparison(
    worker: &mpsc::Sender<ProbeJob>,
    origins: &[TcpListener; 2],
    tls: &TlsAcceptor,
    socks: [SocketAddr; 2],
    ca: &Value,
) {
    const PATH: &str = "/gateway?v=10&encoding=json";
    let authority = format!("{PROTECTED}:{}", origins[0].local_addr().unwrap().port());
    let request = gateway_request(&authority, PATH, socks, ca);
    let hello = |interval| json!({"op": 10, "d": {"heartbeat_interval": interval}}).to_string();
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            submit(worker, &request, None),
            serve_gateway_event(&origins[0], tls, (&authority, PATH), hello(41_250), false),
            serve_gateway_event(&origins[1], tls, (&authority, PATH), hello(42_000), true),
        )
    })
    .await
    .expect("C ABI Gateway comparison did not finish");
    assert_gateway_samples(result.unwrap());
}

pub(super) async fn assert_discovery_comparison(worker: &mpsc::Sender<ProbeJob>) {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let strategy_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = baseline_relay.local_addr().unwrap();
    let request = discovery_request(&baseline, &strategy, target);
    let (result, (), ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            submit(worker, &request, None),
            serve_single_discovery(&baseline, &baseline_relay, target),
            serve_single_discovery(&strategy, &strategy_relay, target),
        )
    })
    .await
    .expect("C ABI Discovery comparison did not finish");
    assert_discovery_samples(result.unwrap());
    check_discovery_idle((&baseline, &baseline_relay), (&strategy, &strategy_relay)).await;
}

pub(super) fn discovery_request(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
    target: std::net::SocketAddr,
) -> Value {
    json!({
        "schema_version": 1,
        "baseline_socks": baseline.local_addr().unwrap(),
        "socks": strategy.local_addr().unwrap(),
        "probe": {"kind": "discord_discovery", "target": target, "ssrc": DISCOVERY_SSRC},
    })
}

pub(super) fn assert_discovery_samples(result: ProbeOutcome) {
    let report = comparison_report(result, "discord_discovery");
    for arm in ["baseline", "strategy"] {
        let sample = &report[arm];
        assert_eq!(sample["reachable"], true);
        assert!(sample["error"].is_null());
        assert_eq!(sample["socks_traffic"], json!(DISCOVERY_TRAFFIC));
    }
}

pub(super) fn assert_gateway_samples(result: ProbeOutcome) {
    let report = comparison_report(result, "discord_gateway");
    for (arm, interval) in [("baseline", 41_250), ("strategy", 42_000)] {
        let sample = &report[arm];
        assert_eq!(sample["status"], 101);
        assert_eq!(sample["reachable"], true);
        assert_eq!(sample["heartbeat_interval_ms"], interval);
        assert!(sample["error"].is_null());
    }
}

pub(super) fn comparison_report(outcome: ProbeOutcome, transport: &str) -> Value {
    assert_eq!(outcome.status, 0);
    let report = outcome.report.unwrap();
    assert_eq!(report["transport"], transport);
    assert_eq!(report.as_object().unwrap().len(), 3);
    for arm in ["baseline", "strategy"] {
        assert!(report[arm].is_object());
    }
    report
}

pub(super) async fn compare_discord(
    jobs: &mpsc::Sender<ProbeJob>,
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    socks: [SocketAddr; 2],
    request: &serde_json::Value,
) {
    assert_discovery_comparison(jobs).await;
    assert_gateway_comparison(jobs, origins, tls, socks, &request["probe"]["ca_pem"]).await;
}

pub(super) async fn compare_https(
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    ca: String,
    socks: [SocketAddr; 2],
    jobs: &mpsc::Sender<ProbeJob>,
) -> (Value, TcpListener, TcpListener) {
    let [baseline_socks, strategy_socks] = socks;
    let baseline_origin = origins[0].local_addr().unwrap();
    let strategy_front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = https_request(strategy_front.local_addr().unwrap(), baseline_origin, ca);
    request["baseline_socks"] = json!(baseline_socks);

    let duplicate = reject_duplicates(jobs, &request).await;

    assert_comparison_success(
        jobs,
        &request,
        origins,
        tls,
        (strategy_front, strategy_socks),
    )
    .await;
    let unstarted = cancel_comparison(jobs, origins, tls, &mut request).await;
    (request, duplicate, unstarted)
}

pub(super) async fn reject_duplicates(
    jobs: &mpsc::Sender<ProbeJob>,
    request: &serde_json::Value,
) -> TcpListener {
    let duplicate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert_duplicate_socks_rejected(jobs, request, &duplicate, duplicate.local_addr().unwrap())
        .await;
    if let Ok(duplicate) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        let SocketAddr::V6(mut alias) = duplicate.local_addr().unwrap() else {
            unreachable!("the fixture owns an IPv6 listener");
        };
        alias.set_scope_id(1);
        assert_duplicate_socks_rejected(jobs, request, &duplicate, alias.into()).await;
    }
    duplicate
}

pub(super) async fn assert_duplicate_socks_rejected(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    trap: &TcpListener,
    baseline_alias: SocketAddr,
) {
    let mut invalid = request.clone();
    invalid["baseline_socks"] = json!(baseline_alias);
    invalid["socks"] = json!(trap.local_addr().unwrap());
    let result = timeout(Duration::from_secs(3), submit(worker, &invalid, None))
        .await
        .expect("duplicate SOCKS endpoints were not rejected promptly")
        .unwrap();
    assert_eq!(result.status, 1);
    assert!(result.report.is_none());
    assert!(
        timeout(QUIET_WINDOW, trap.accept()).await.is_err(),
        "a duplicate route connected to SOCKS",
    );
}

pub(super) async fn cancel_comparison(
    jobs: &mpsc::Sender<ProbeJob>,
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    request: &mut serde_json::Value,
) -> TcpListener {
    let unstarted_strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    request["socks"] = json!(unstarted_strategy.local_addr().unwrap());
    tokio::select! {
        biased;
        _ = unstarted_strategy.accept() => panic!("a cancelled comparison dialed the strategy SOCKS endpoint"),
        () = assert_cancel_closes_peer(jobs, &origins[0], tls, request) => {},
    }
    assert!(
        timeout(QUIET_WINDOW, unstarted_strategy.accept())
            .await
            .is_err(),
        "strategy dialed after the baseline was cancelled",
    );
    unstarted_strategy
}

fn gateway_request(authority: &str, path: &str, socks: [SocketAddr; 2], ca: &Value) -> Value {
    json!({
        "schema_version": 1,
        "baseline_socks": socks[0],
        "socks": socks[1],
        "probe": {"kind": "discord_gateway", "target": format!("wss://{authority}{path}"), "ca_pem": ca},
    })
}

async fn check_discovery_idle(
    (baseline, baseline_relay): (&TcpListener, &UdpSocket),
    (strategy, strategy_relay): (&TcpListener, &UdpSocket),
) {
    tokio::join!(
        assert_single_discovery_quiet(baseline, baseline_relay),
        assert_single_discovery_quiet(strategy, strategy_relay),
    );
}
