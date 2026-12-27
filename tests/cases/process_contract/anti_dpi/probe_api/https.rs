use super::*;

pub(super) async fn probe_once() {
    let https_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_origin.local_addr().unwrap();
    let (_, tls, https_ca) = tls_pair();
    let (http3_origin, http3_ca) = http3::origin();
    let http3_addr = http3_origin.local_addr().unwrap();
    let (socks, _directory, _process) = start_dual(https_addr, http3_addr).await;
    probe_https(&https_origin, https_addr, &tls, &https_ca, socks).await;
    probe_http3(&http3_origin, http3_addr, &http3_ca, socks).await;
    assert_no_more(&https_origin, &http3_origin).await;
}

async fn start_dual(
    https_addr: SocketAddr,
    http3_addr: SocketAddr,
) -> (SocketAddr, tempfile::TempDir, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let config = json!([{
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [
            {"conditions": {"network": "tcp"}, "override_address": https_addr},
            {"conditions": {"network": "udp"}, "override_address": http3_addr},
        ],
    }]);
    let (directory, process) = start_proxy(config, [reservation]).await;
    (socks, directory, process)
}

async fn probe_https(
    https_origin: &TcpListener,
    https_addr: SocketAddr,
    tls: &tokio_rustls::TlsAcceptor,
    https_ca: &str,
    socks: SocketAddr,
) {
    let url = format!(
        "https://{PROTECTED}:{}/test?phase=anti-dpi",
        https_addr.port()
    );
    let request = single_request(&url, https_ca, socks, Transport::Https);
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(probe(request), &done),
            serve_probe(https_origin, tls, Some(b"data"), &done)
        )
    })
    .await
    .expect("single HTTPS GET did not finish");
    assert_single_http_body(report.unwrap(), Transport::Https);
}

async fn probe_http3(
    http3_origin: &quinn::Endpoint,
    http3_addr: SocketAddr,
    http3_ca: &str,
    socks: SocketAddr,
) {
    let url = format!("https://{PROTECTED}:{}/test?phase=http3", http3_addr.port());
    let request = single_request(&url, http3_ca, socks, Transport::Http3);
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            notify_probe_done(probe_with_timeout(request, Duration::from_secs(3)), &done),
            http3::serve_probe(http3_origin, http3::Reply::Get(Some(b"data")), &done)
        )
    })
    .await
    .expect("single HTTP/3 GET did not finish");
    assert_single_http_body(report.unwrap(), Transport::Http3);
}

async fn assert_no_more(https_origin: &TcpListener, http3_origin: &quinn::Endpoint) {
    let (https, http3) = tokio::join!(
        timeout(QUIET_WINDOW, https_origin.accept()),
        timeout(QUIET_WINDOW, http3_origin.accept())
    );
    assert!(
        https.is_err() && http3.is_err(),
        "single probe used another origin connection"
    );
}

pub(super) async fn report_close() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (_, tls, ca) = tls_pair();
    let (socks, _directory, _process) = start_tcp(origin_addr).await;
    let target = format!("https://{PROTECTED}:{}/test", origin_addr.port());

    for (response, status, phase) in [
        (b"HTTP/1.1 200".as_slice(), None, Phase::HttpHeaders),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".as_slice(),
            Some(200),
            Phase::HttpBody,
        ),
    ] {
        let request = single_request(&target, &ca, socks, Transport::Https);
        probe_incomplete(request, &origin, &tls, response, (status, phase)).await;
    }
}

pub(super) async fn typed_http3() {
    let (origin, ca) = http3::origin();
    let origin_addr = origin.local_addr().unwrap();
    let reservations =
        std::array::from_fn::<_, 2, _>(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [baseline, strategy] = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = http3::stand(baseline, strategy, origin_addr);
    let (_directory, _process) = start_proxy(config, reservations).await;

    let target = format!(
        "https://{PROTECTED}:{}/test?phase=http3",
        origin_addr.port()
    );
    let report = compare_http3(&origin, &target, &ca, baseline, strategy).await;
    drop((target, ca));
    assert_http3_report(&report);
    assert_http3_traffic(&report);
}

fn assert_single_http_body(report: SingleProbeReport, transport: Transport) {
    assert_eq!(report.transport, transport);
    assert!(report.sample.reachable());
    assert_eq!(report.sample.status, Some(200));
    assert_eq!(report.sample.body_bytes, Some(4));
    assert!(report.sample.failed_phase.is_none());
    assert!(report.sample.error.is_none());
    assert!(report.sample.failure_reason.is_none());
    assert!(json!(&report.sample).get("failure_reason").is_none());
    let traffic = report.sample.socks_traffic;
    assert!(traffic.tcp_sent_bytes > 0 && traffic.tcp_received_bytes > 0);
    let udp = transport == Transport::Http3;
    assert_eq!(traffic.udp_sent_bytes > 0, udp);
    assert_eq!(traffic.udp_received_bytes > 0, udp);
}

fn single_request<'a>(
    url: &'a str,
    ca: &'a str,
    socks: SocketAddr,
    transport: Transport,
) -> SingleProbeRequest<'a> {
    SingleProbeRequest {
        target: url,
        socks,
        transport,
        get_body: true,
        ca_pem: Some(ca.as_bytes()),
    }
}

async fn serve_incomplete(origin: &TcpListener, tls: &tokio_rustls::TlsAcceptor, response: &[u8]) {
    let (socket, _) = origin.accept().await.unwrap();
    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
    let mut headers = Vec::new();
    loop {
        let start = headers.len();
        assert_ne!(stream.read_until(b'\n', &mut headers).await.unwrap(), 0);
        if &headers[start..] == b"\r\n" {
            break;
        }
    }
    assert!(headers.starts_with(b"GET /test HTTP/1.1\r\n"));
    stream.get_mut().write_all(response).await.unwrap();
    stream.get_mut().shutdown().await.unwrap();
}

async fn probe_incomplete(
    request: SingleProbeRequest<'_>,
    origin: &TcpListener,
    tls: &tokio_rustls::TlsAcceptor,
    response: &[u8],
    expected: (Option<u16>, Phase),
) {
    let (status, phase) = expected;
    let (report, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(probe(request), serve_incomplete(origin, tls, response))
    })
    .await
    .expect("incomplete HTTPS response did not finish");
    let sample = report.unwrap().sample;
    assert_eq!(sample.failure_reason, Some(FailureReason::ConnectionClosed));
    assert_eq!(sample.failed_phase, Some(phase));
    assert_eq!(sample.status, status);
}

async fn compare_http3(
    origin: &quinn::Endpoint,
    target: &str,
    ca: &str,
    baseline: SocketAddr,
    strategy: SocketAddr,
) -> blazecore::anti_dpi_probe::Report {
    let request = ProbeRequest {
        target,
        baseline,
        strategy,
        transport: Transport::Http3,
        get_body: true,
        ca_pem: Some(ca.as_bytes()),
    };
    let done = Notify::new();
    let (report, ()) = timeout(Duration::from_secs(12), async {
        tokio::join!(
            notify_probe_done(compare(request), &done),
            http3::serve_probe(origin, http3::Reply::Get(Some(b"data")), &done),
        )
    })
    .await
    .expect("public HTTP/3 comparison did not finish");
    report.unwrap()
}

fn assert_http3_report(report: &blazecore::anti_dpi_probe::Report) {
    assert!(matches!(report.transport, Transport::Http3));
    assert!(matches!(
        report.baseline.failed_phase,
        Some(Phase::QuicHandshake)
    ));
    assert_eq!(report.baseline.status, None);
    assert!(report.baseline.error.is_some());
    assert!(!report.baseline.reachable());
    assert_eq!(report.strategy.status, Some(200));
    assert_eq!(report.strategy.body_bytes, Some(4));
    assert!(report.strategy.failed_phase.is_none());
    assert!(report.strategy.error.is_none());
    assert!(report.strategy.failure_reason.is_none());
    assert!(report.strategy.reachable());
}

fn assert_http3_traffic(report: &blazecore::anti_dpi_probe::Report) {
    for sample in [&report.baseline, &report.strategy] {
        assert_eq!(sample.socks_traffic.tcp_sent_bytes, 13);
        assert_eq!(sample.socks_traffic.tcp_received_bytes, 12);
        assert!(
            sample.socks_traffic.udp_sent_bytes >= 10 + 1200,
            "{sample:?}"
        );
    }
    assert_eq!(report.baseline.socks_traffic.udp_received_bytes, 0);
    assert!(report.strategy.socks_traffic.udp_received_bytes > 10);
}
