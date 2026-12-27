use super::*;

pub(super) async fn compare_https() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline_gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stand = start_comparison(&gateway, &baseline_gateway).await;
    for (body, status, exit) in [
        (None, 204, 0),
        (Some(&b"data"[..]), 200, 0),
        (Some(&b""[..]), 200, 1),
    ] {
        let output = compare_routes(&stand, &baseline_gateway, &gateway, &origin, body).await;
        check_result(output, body, status, exit);
    }
}

fn probe_command(stand: &Comparison, body: Option<&[u8]>) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command.arg("probe-anti-dpi");
    if body.is_some() {
        command.arg("--get");
    }
    command
        .args([
            &format!("https://{PROTECTED}/test?phase=anti-dpi"),
            &stand.baseline_addr.to_string(),
            &stand.strategy_addr.to_string(),
        ])
        .arg(&stand.ca_path)
        .kill_on_drop(true);
    command
}

async fn compare_routes(
    stand: &Comparison,
    baseline_gateway: &TcpListener,
    gateway: &TcpListener,
    origin: &TcpListener,
    body: Option<&[u8]>,
) -> std::process::Output {
    let mut command = probe_command(stand, body);
    let probe_done = tokio::sync::Notify::new();
    let request = async {
        let output = command.output().await;
        probe_done.notify_one();
        output
    };
    let (output, (), ()) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            request,
            relay_probe(baseline_gateway, gateway, origin),
            serve_probe(origin, &stand.acceptor, body, &probe_done)
        )
    })
    .await
    .expect("proxy comparison timed out");
    output.unwrap()
}

fn check_traffic(report: &Value) {
    // The local TCP counters include the SOCKS handshake and encrypted TLS records.
    let handshake_sent = (10 + PROTECTED.len()) as u64;
    for (route, minimum_tcp_received) in [("baseline", 12), ("strategy", 13)] {
        let traffic = &report[route]["socks_traffic"];
        assert!(
            traffic["tcp_sent_bytes"].as_u64().unwrap() > handshake_sent,
            "{report}"
        );
        assert!(
            traffic["tcp_received_bytes"].as_u64().unwrap() >= minimum_tcp_received,
            "{report}"
        );
        assert_eq!(traffic["udp_sent_bytes"], 0, "{report}");
        assert_eq!(traffic["udp_received_bytes"], 0, "{report}");
    }
}

fn check_result(output: std::process::Output, body: Option<&[u8]>, status: i32, exit: i32) {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["baseline"]["status"].is_null(), "{report}");
    assert!(report["baseline"]["error"].is_string(), "{report}");
    assert_eq!(
        report["baseline"]["failed_phase"], "tls_handshake",
        "{report}"
    );
    assert_eq!(report["strategy"]["status"], status, "{report}");
    assert!(report["strategy"]["error"].is_null(), "{report}");
    assert!(report["strategy"].get("failed_phase").is_none(), "{report}");
    assert_eq!(
        report["strategy"]["body_bytes"].as_u64(),
        body.map(|bytes| bytes.len() as u64),
        "{report}",
    );
    if body.is_none() {
        assert!(report["strategy"].get("body_bytes").is_none(), "{report}");
    }
    check_traffic(&report);
}

async fn relay_probe(baseline: &TcpListener, strategy: &TcpListener, origin: &TcpListener) {
    let destination = origin.local_addr().unwrap();
    let (baseline, ()) = tokio::join!(
        relay_tls_record(baseline, destination, true),
        relay_split_probe(strategy, destination),
    );
    assert!(baseline > 4);
}

async fn relay_split_probe(gateway: &TcpListener, origin: SocketAddr) {
    let (mut inbound, _) = gateway.accept().await.unwrap();
    let mut outbound = TcpStream::connect(origin).await.unwrap();
    relay_records(&mut inbound, &mut outbound).await;
    if let Err(error) = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await {
        // The probe can close while the origin still holds the GET body open.
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
            "TCP probe relay failed ({error})"
        );
    }
}

async fn relay_records(inbound: &mut TcpStream, outbound: &mut TcpStream) {
    for expected in [2u16, 2, 10] {
        let mut header = [0; 5];
        inbound.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        assert_eq!(u16::from_be_bytes([header[3], header[4]]), expected);
        let mut prefix = [0; 10];
        let prefix = &mut prefix[..usize::from(expected)];
        inbound.read_exact(prefix).await.unwrap();
        outbound.write_all(&header).await.unwrap();
        outbound.write_all(prefix).await.unwrap();
    }
}

fn check_invalid_pipeline(path: &std::path::Path, config: &Value) {
    let mut delayed = config.clone();
    delayed[1]["rules"][0]["client_chain"] =
        json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}});
    check_invalid_config(path, &delayed, "requires TCP_NODELAY");

    let mut invalid = config.clone();
    invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"] =
        json!({"strategy": "quic_initial_repeat"});
    check_invalid_config(path, &invalid, "invalid_config_field at /settings");
    check_pipeline_offsets(path, config);
    let mut invalid = config.clone();
    invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"] = json!({
        "strategy": "tls_record_split",
        "record_split_offsets": [1, 2, 3, 4, 5, 6, 7, 8],
        "sni_split": "middle",
    });
    check_invalid_config(path, &invalid, "invalid_config_field at /settings");
}

fn check_pipeline_offsets(path: &std::path::Path, config: &serde_json::Value) {
    for offsets in [
        json!([]),
        json!([2, 2]),
        json!([16_384]),
        json!([1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ] {
        let mut invalid = config.clone();
        invalid[0]["global_settings"]["anti_dpi_profiles"]["video"]["prepare"]["record_split_offsets"] =
            offsets;
        check_invalid_config(path, &invalid, "invalid_config_field at /settings");
    }
}

fn probe_config(
    strategy_addr: std::net::SocketAddr,
    baseline_addr: std::net::SocketAddr,
    gateway: &TcpListener,
    baseline_gateway: &TcpListener,
    config_path: &std::path::Path,
) -> Value {
    let mut config = initial_config(strategy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split", "record_split_offsets": [2, 4, 14]},
        "tcp_write_split": {"first_write_bytes": 5, "additional_write_boundaries": [9, 32]},
    });
    check_invalid_pipeline(config_path, &config);
    let mut ordinary = config[1].clone();
    ordinary["address"] = json!(baseline_addr);
    ordinary["rules"][0]["override_address"] = json!(baseline_gateway.local_addr().unwrap());
    ordinary["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("anti_dpi");
    config.as_array_mut().unwrap().push(ordinary);
    config
}

async fn start_comparison(gateway: &TcpListener, baseline_gateway: &TcpListener) -> Comparison {
    let baseline = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let strategy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let baseline_addr = baseline.local_addr().unwrap();
    let strategy_addr = strategy.local_addr().unwrap();
    let (directory, config_path, ca_path, acceptor) =
        prepare_comparison(baseline_addr, strategy_addr, gateway, baseline_gateway);
    drop((baseline, strategy));
    let mut proxy = Process::start(&config_path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    Comparison {
        _proxy: proxy,
        _directory: directory,
        ca_path,
        acceptor,
        baseline_addr,
        strategy_addr,
    }
}

struct Comparison {
    _proxy: Process,
    _directory: tempfile::TempDir,
    ca_path: std::path::PathBuf,
    acceptor: TlsAcceptor,
    baseline_addr: SocketAddr,
    strategy_addr: SocketAddr,
}

fn prepare_comparison(
    baseline_addr: std::net::SocketAddr,
    strategy_addr: std::net::SocketAddr,
    gateway: &TcpListener,
    baseline_gateway: &TcpListener,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    TlsAcceptor,
) {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.json");
    let ca_path = directory.path().join("ca.pem");
    let config = probe_config(
        strategy_addr,
        baseline_addr,
        gateway,
        baseline_gateway,
        &config_path,
    );
    std::fs::write(
        &config_path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    let (_, acceptor, ca) = tls_pair();
    std::fs::write(&ca_path, ca).unwrap();
    (directory, config_path, ca_path, acceptor)
}
