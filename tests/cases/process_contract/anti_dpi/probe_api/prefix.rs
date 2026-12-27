use super::*;

pub(super) async fn check_body_prefix() {
    let https = tcp_origins().await;
    let (_, tls, https_ca) = tls_pair();
    let (h3_baseline, h3_baseline_ca) = http3::origin();
    let (h3_strategy, h3_strategy_ca) = http3::origin();
    let https_addrs = https.each_ref().map(|socket| socket.local_addr().unwrap());
    let h3_addrs = h3_addresses(&h3_baseline, &h3_strategy);
    let (directory, _process, socks) = mixed_pair(https_addrs, h3_addrs).await;

    let ca_path = directory.path().join("trusted-https.pem");
    std::fs::write(&ca_path, https_ca).unwrap();
    let https_report = compare_https_body_prefix(socks, &https, &tls, &ca_path).await;
    assert_body_prefix_report(&https_report, "https");

    let h3_ca = format!("{h3_baseline_ca}\n{h3_strategy_ca}");
    let h3_target = format!("https://{PROTECTED}:{}/prefix", h3_addrs[0].port());
    check_h3_prefix(socks, &h3_target, &h3_ca, &h3_baseline, &h3_strategy).await;
    assert_origins_quiet(&https, &h3_baseline, &h3_strategy).await;
}

async fn compare_https_body_prefix(
    [baseline, strategy]: [SocketAddr; 2],
    origins: &[TcpListener; 2],
    tls: &tokio_rustls::TlsAcceptor,
    ca: &std::path::Path,
) -> Value {
    let port = origins[0].local_addr().unwrap().port();
    let target = format!("https://{PROTECTED}:{port}/test?phase=anti-dpi");
    let mut command = https_command(target, baseline, strategy, ca);
    let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
    let (output, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            notify_probe_done(
                notify_probe_done(command.output(), &baseline_done),
                &strategy_done
            ),
            serve_probe(&origins[0], tls, Some(UNRELATED_BODY), &baseline_done),
            serve_https_body_prefix(&origins[1], tls, &strategy_done),
        )
    })
    .await
    .expect("HTTPS prefix comparison did not finish");
    read_probe_cli_report(output.unwrap(), 0)
}

fn https_command(
    target: String,
    baseline: SocketAddr,
    strategy: SocketAddr,
    ca: &std::path::Path,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--get",
            "--expect-body-prefix",
            EXPECTED_BODY_PREFIX,
        ])
        .arg(target)
        .arg(baseline.to_string())
        .arg(strategy.to_string())
        .arg(ca)
        .kill_on_drop(true);
    command
}

async fn serve_http3_body_prefix(origin: &quinn::Endpoint, short: bool, done: &Notify) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut response) = request.resolve_request().await.unwrap();
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().host(), Some(PROTECTED));
    assert_eq!(request.uri().path(), "/prefix");
    send_prefix(&mut response, short).await;
    done.notified().await;
}

async fn send_prefix(
    response: &mut h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    short: bool,
) {
    response
        .send_response(http::Response::builder().status(200).body(()).unwrap())
        .await
        .unwrap();
    response
        .send_data(bytes::Bytes::from_static(FIRST_BODY_FRAME))
        .await
        .unwrap();
    if short {
        response.finish().await.unwrap();
    } else {
        response
            .send_data(bytes::Bytes::from_static(LAST_BODY_FRAME))
            .await
            .unwrap();
    }
}

fn assert_body_prefix_report(report: &Value, transport: &str) {
    assert_eq!(report["transport"], transport);
    let baseline = &report["baseline"];
    assert_eq!(baseline["status"], 200);
    assert_eq!(baseline["failed_phase"], "http_body");
    assert_eq!(baseline["failure_reason"], "body_prefix_mismatch");
    assert_eq!(
        baseline["error"],
        "HTTP response body did not match the expected prefix"
    );
    assert!(baseline.get("body_bytes").is_none());
    let strategy = &report["strategy"];
    assert_eq!(strategy["status"], 200);
    assert_eq!(strategy["body_bytes"], EXPECTED_BODY_PREFIX.len());
    assert_eq!(strategy["error"], Value::Null);
    assert!(strategy.get("failure_reason").is_none());
    assert_private(report, transport);
}

fn assert_private(report: &Value, transport: &str) {
    let serialized = report.to_string();
    for private in [
        EXPECTED_BODY_PREFIX,
        "fixture-",
        "prefix-private-tail",
        "unrelated-private-body",
    ] {
        assert!(
            !serialized.contains(private),
            "body data leaked into {transport} report"
        );
    }
}

async fn compare_prefix(
    socks: [SocketAddr; 2],
    h3_target: &str,
    h3_ca: &str,
) -> blazecore::anti_dpi_probe::Report {
    let [baseline, strategy] = socks;
    compare_with_options(
        ProbeRequest {
            target: h3_target,
            baseline,
            strategy,
            transport: Transport::Http3,
            get_body: true,
            ca_pem: Some(h3_ca.as_bytes()),
        },
        HttpProbeOptions {
            timeout: Duration::from_secs(5),
            expected_body_prefix: Some(EXPECTED_BODY_PREFIX.as_bytes()),
        },
    )
    .await
    .unwrap()
}

async fn check_h3_prefix(
    socks: [SocketAddr; 2],
    h3_target: &str,
    h3_ca: &str,
    h3_baseline: &quinn::Endpoint,
    h3_strategy: &quinn::Endpoint,
) {
    // Keep the probe future out of the join state shared with both HTTP/3 servers.
    let comparison = Box::pin(compare_prefix(socks, h3_target, h3_ca));
    let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
    let (report, (), ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            notify_probe_done(
                notify_probe_done(comparison, &baseline_done),
                &strategy_done
            ),
            serve_http3_body_prefix(h3_baseline, true, &baseline_done),
            serve_http3_body_prefix(h3_strategy, false, &strategy_done),
        )
    })
    .await
    .expect("HTTP/3 prefix comparison did not finish");
    assert_prefix_mismatch(report);
}

fn assert_prefix_mismatch(report: blazecore::anti_dpi_probe::Report) {
    assert_eq!(
        report.baseline.failure_reason,
        Some(FailureReason::BodyPrefixMismatch)
    );
    assert_eq!(report.baseline.failed_phase, Some(Phase::HttpBody));
    assert!(!report.baseline.reachable());
    assert!(report.strategy.reachable());
    assert_body_prefix_report(&json!(report), "http3");
}
