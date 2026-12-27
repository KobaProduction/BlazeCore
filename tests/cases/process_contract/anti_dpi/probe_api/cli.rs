use super::*;

pub(super) async fn exit_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = listener.local_addr().unwrap().to_string();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let target_arg = target.to_string();
    let ssrc = DISCOVERY_SSRC.to_string();
    let output = run_discovery(&listener, &relay, target, &socks).await;
    check_discovery(output);
    assert_single_discovery_quiet(&listener, &relay).await;
    let output = run_https(&listener, &socks).await;
    check_https(output);
    invalid_single(&listener, &socks, target_arg, ssrc).await;
}

async fn run_discovery(
    listener: &tokio::net::TcpListener,
    relay: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    socks: &str,
) -> std::process::Output {
    let target_arg = target.to_string();
    let ssrc = DISCOVERY_SSRC.to_string();
    let mut discovery = command(&["--discord-discovery", &target_arg, &ssrc, socks]);
    let (output, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            discovery.output(),
            serve_single_discovery(listener, relay, target)
        )
    })
    .await
    .expect("single Discovery command did not finish");
    output.unwrap()
}

fn check_discovery(output: std::process::Output) {
    let report = read_probe_cli_report(output, 0);
    let elapsed = report["sample"]["elapsed_ms"].as_u64().unwrap();
    assert_eq!(
        report,
        json!({
            "transport": "discord_discovery", "sample": {
                "reachable": true, "elapsed_ms": elapsed, "error": null,
                "socks_traffic": DISCOVERY_TRAFFIC,
            },
        })
    );
}

async fn run_https(listener: &tokio::net::TcpListener, socks: &str) -> std::process::Output {
    let mut https = command(&["https://127.0.0.1:4433/", socks]);
    let (output, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(https.output(), async {
            let mut control = accept_probe_greeting(listener).await;
            control.write_all(&[5, 0xff]).await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        })
    })
    .await
    .expect("single HTTPS command did not report its SOCKS rejection");
    output.unwrap()
}

fn check_https(output: std::process::Output) {
    let report = read_probe_cli_report(output, 1);
    let elapsed = report["sample"]["elapsed_ms"].as_u64().unwrap();
    assert_eq!(
        report,
        json!({
            "transport": "https", "sample": {
                "status": null, "elapsed_ms": elapsed, "error": "SOCKS server rejected auth method",
                "failed_phase": "socks_handshake", "failure_reason": "socks_rejected", "socks_traffic": {
                    "tcp_sent_bytes": 3, "tcp_received_bytes": 2,
                    "udp_sent_bytes": 0, "udp_received_bytes": 0,
                },
            },
        })
    );
}

async fn invalid_single(
    listener: &tokio::net::TcpListener,
    socks: &str,
    target_arg: String,
    ssrc: String,
) {
    let output = timeout(
        Duration::from_secs(5),
        command(&["--discord-discovery", &target_arg, &ssrc, socks, socks]).output(),
    )
    .await
    .expect("invalid single command did not exit")
    .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(output.stderr, b"Anti-DPI probe: expected --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>\n");
    assert!(
        timeout(QUIET_WINDOW, listener.accept()).await.is_err(),
        "single probe used another SOCKS connection"
    );
}

pub(super) async fn route_timeout() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    timeout(Duration::from_secs(4), async {
        for transport in [Transport::Https, Transport::Http3] {
            transport_deadline(&baseline, &strategy, transport).await;
        }
        discord_deadline(&baseline, &strategy, &target).await;
    })
    .await
    .expect("manual comparison did not finish within the configured budgets");
}

pub(super) async fn discord_timeout() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut command = discord_command(&baseline, &strategy, &target);
    let (output, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            command.output(),
            observe_stalled_probe_routes(&baseline, &strategy),
        )
    })
    .await
    .expect("manual probe CLI did not finish");
    check_discord_timeout(output);
}

fn discord_command(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
    target: &tokio::net::UdpSocket,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--timeout-ms",
            &PROBE_DEADLINE_MS.to_string(),
            "--discord-discovery",
            &target.local_addr().unwrap().to_string(),
            &DISCOVERY_SSRC.to_string(),
            &baseline.local_addr().unwrap().to_string(),
            &strategy.local_addr().unwrap().to_string(),
        ])
        .kill_on_drop(true);
    command
}

fn check_discord_timeout(output: std::io::Result<std::process::Output>) {
    let output = output.unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["transport"], "discord_discovery");
    for (name, received) in [("baseline", 1), ("strategy", 0)] {
        let sample = &report[name];
        assert_eq!(sample["reachable"], false);
        assert_eq!(sample["failed_phase"], "socks_handshake");
        assert_eq!(sample["failure_reason"], "deadline");
        assert!(sample["error"].is_string());
        assert_probe_deadline(sample["elapsed_ms"].as_u64().unwrap());
        assert_eq!(
            sample["socks_traffic"],
            json!(stalled_socks_traffic(received))
        );
    }
}

async fn observe_stalled_probe_routes(baseline: &TcpListener, strategy: &TcpListener) {
    let mut control = accept_probe_greeting(baseline).await;
    let mut buffer = [0];
    timeout(Duration::from_secs(3), async {
        // The baseline sends a partial reply and the strategy stays silent.
        // Both must close on their own deadline.
        control.write_all(&[5]).await.unwrap();
        assert_eq!(control.read(&mut buffer).await.unwrap(), 0);
        let mut control = accept_probe_greeting(strategy).await;
        assert_eq!(control.read(&mut buffer).await.unwrap(), 0);
    })
    .await
    .expect("stalled SOCKS attempts did not close on their configured deadlines");
}

fn assert_probe_deadline(elapsed_ms: u64) {
    assert!(
        elapsed_ms >= PROBE_DEADLINE_MS - 2,
        "attempt stopped early at {elapsed_ms} ms"
    );
}

fn stalled_socks_traffic(tcp_received_bytes: u64) -> SocksTraffic {
    SocksTraffic {
        tcp_sent_bytes: 3,
        tcp_received_bytes,
        ..Default::default()
    }
}

fn command(args: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args(["probe-anti-dpi", "--single"])
        .args(args)
        .kill_on_drop(true);
    command
}

async fn discord_deadline(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
    target: &tokio::net::UdpSocket,
) {
    let request = DiscordDiscoveryProbeRequest {
        target: target.local_addr().unwrap(),
        ssrc: DISCOVERY_SSRC,
        baseline: baseline.local_addr().unwrap(),
        strategy: strategy.local_addr().unwrap(),
    };
    let (report, ()) = tokio::join!(
        compare_discord_discovery_with_timeout(request, PROBE_DEADLINE),
        observe_stalled_probe_routes(baseline, strategy),
    );
    let report = report.unwrap();
    for (sample, received) in [(report.baseline, 1), (report.strategy, 0)] {
        check_discord_deadline(sample, received);
    }
}

async fn transport_deadline(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
    transport: Transport,
) {
    let request = ProbeRequest {
        target: "https://127.0.0.1/",
        baseline: baseline.local_addr().unwrap(),
        strategy: strategy.local_addr().unwrap(),
        transport,
        get_body: false,
        ca_pem: None,
    };
    let (report, ()) = tokio::join!(
        compare_with_timeout(request, PROBE_DEADLINE),
        observe_stalled_probe_routes(baseline, strategy),
    );
    let report = report.unwrap();
    assert_eq!(report.transport, transport);
    for (sample, received) in [(report.baseline, 1), (report.strategy, 0)] {
        check_transport_deadline(sample, received);
    }
}

fn check_discord_deadline(
    sample: blazecore::anti_dpi_probe::DiscordDiscoverySample,
    received: u64,
) {
    assert_eq!(
        sample.failed_phase,
        Some(DiscordDiscoveryPhase::SocksHandshake)
    );
    assert_eq!(sample.failure_reason, Some(FailureReason::Deadline));
    assert!(sample.error.is_some());
    assert!(!sample.reachable);
    assert_probe_deadline(sample.elapsed_ms);
    assert_eq!(sample.socks_traffic, stalled_socks_traffic(received));
}

fn check_transport_deadline(sample: Sample, received: u64) {
    assert_eq!(sample.failed_phase, Some(Phase::SocksHandshake));
    assert_eq!(sample.failure_reason, Some(FailureReason::Deadline));
    assert!(sample.error.is_some());
    assert_eq!(sample.status, None);
    assert_probe_deadline(sample.elapsed_ms);
    assert_eq!(sample.socks_traffic, stalled_socks_traffic(received));
}
