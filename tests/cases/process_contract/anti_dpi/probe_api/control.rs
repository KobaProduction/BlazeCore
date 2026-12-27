use super::*;

pub(super) async fn release_outbound() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, _directory, _process) = start_repeat(&silent).await;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let baseline = control.local_addr().unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (closed, observed_eof) = oneshot::channel();
    let relay = AbortOnDropHandle::new(tokio::spawn(forward_control(control, proxy_addr, closed)));
    let native_bind = cancel_http3(&silent, baseline, &second).await;
    assert_closed(observed_eof, native_bind, &second, relay).await;
}

async fn start_repeat(silent: &tokio::net::UdpSocket) -> (SocketAddr, tempfile::TempDir, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = repeat_proxy(proxy_addr, silent);
    let (directory, process) = start_proxy(config, [reservation]).await;
    (proxy_addr, directory, process)
}

async fn cancel_http3(
    silent: &tokio::net::UdpSocket,
    baseline: std::net::SocketAddr,
    second: &tokio::net::TcpListener,
) -> SocketAddr {
    let target = cancel_target(silent);
    let strategy = second.local_addr().unwrap();
    let mut probe = Box::pin(compare(http3_comparison(&target, baseline, strategy)));
    let peer = timeout(Duration::from_secs(3), async {
        tokio::select! {
            _peer = observe_initial_repeat(silent) => _peer,
            _ = probe.as_mut() => panic!("the in-flight comparison completed before cancellation"),
        }
    })
    .await
    .expect("the public comparison did not start a QUIC handshake");
    let native_bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, peer.port()));
    let error = UdpSocket::bind(native_bind).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AddrInUse);

    drop(probe);
    native_bind
}

fn cancel_target(silent: &UdpSocket) -> String {
    format!(
        "https://{PROTECTED}:{}/cancel",
        silent.local_addr().unwrap().port()
    )
}

fn http3_comparison(
    target: &str,
    baseline: std::net::SocketAddr,
    strategy: SocketAddr,
) -> ProbeRequest<'_> {
    ProbeRequest {
        target,
        baseline,
        strategy,
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    }
}

async fn assert_closed(
    observed_eof: oneshot::Receiver<()>,
    native_bind: std::net::SocketAddr,
    second: &tokio::net::TcpListener,
    relay: AbortOnDropHandle<()>,
) {
    timeout(Duration::from_secs(1), observed_eof)
        .await
        .expect("SOCKS control still open after dropping comparison future")
        .unwrap();
    let _released = bind_after_release(native_bind).await;
    assert!(
        timeout(QUIET_WINDOW, second.accept()).await.is_err(),
        "cancelled comparison opened the second route"
    );
    timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
}

pub(super) async fn release_discovery() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = relay.local_addr().unwrap();
    let mut probe = Box::pin(compare_discord_discovery(discovery_request(
        target, &first, &second,
    )));
    let receive = receive_discovery(&first, target, &relay);
    let control = timeout(Duration::from_secs(3), async {
        tokio::select! {
            _control = receive => _control,
            _ = probe.as_mut() => panic!("the Discovery comparison completed before cancellation"),
        }
    })
    .await
    .expect("the public comparison did not send a Discovery request");

    drop(probe);
    assert_disconnected(control, &second).await;
}

async fn assert_disconnected(mut control: tokio::net::TcpStream, second: &tokio::net::TcpListener) {
    let mut buffer = [0; 1];
    let length = timeout(Duration::from_secs(2), control.read(&mut buffer))
        .await
        .expect("SOCKS control still open after dropping the Discovery comparison")
        .unwrap();
    assert_eq!(length, 0);
    assert!(
        timeout(QUIET_WINDOW, second.accept()).await.is_err(),
        "cancelled Discovery comparison opened the second route"
    );
}

pub(super) async fn report_eof() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Keep the UDP relay bound until both samples complete. Only the TCP
    // control connection closes, so a UDP ICMP error cannot explain the result.
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reject_strategy = reject(&strategy);
    let request = control_request(&baseline, &strategy);
    let (report, first_datagram, ()) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            compare(request),
            close_probe_control_after_initial(&baseline, &relay),
            reject_strategy
        )
    })
    .await
    .expect("HTTP/3 comparison with a closing SOCKS relay did not finish");
    let report = report.unwrap();
    assert_rejection(report, first_datagram);
    malformed_greeting(&strategy).await;
}

fn control_request(
    baseline: &tokio::net::TcpListener,
    strategy: &tokio::net::TcpListener,
) -> ProbeRequest<'static> {
    ProbeRequest {
        target: "https://127.0.0.1:4433/",
        baseline: baseline.local_addr().unwrap(),
        strategy: strategy.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    }
}

fn assert_rejection(report: blazecore::anti_dpi_probe::Report, first_datagram: u64) {
    assert_eq!(report.transport, Transport::Http3);
    assert_probe_control_eof(&report.baseline, 13, 12, first_datagram);
    assert_eq!(report.strategy.failed_phase, Some(Phase::SocksHandshake));
    assert_eq!(
        report.strategy.failure_reason,
        Some(FailureReason::SocksRejected)
    );
    assert_eq!(
        report.strategy.error.as_deref(),
        Some("SOCKS UDP ASSOCIATE failed ([05, 02, 00])")
    );
    assert_eq!(
        report.strategy.socks_traffic,
        SocksTraffic {
            tcp_sent_bytes: 13,
            tcp_received_bytes: 5,
            ..Default::default()
        }
    );
}

async fn malformed_greeting(strategy: &tokio::net::TcpListener) {
    let malformed = reject_greeting(strategy);
    let request = SingleProbeRequest {
        target: "https://127.0.0.1:4433/",
        socks: strategy.local_addr().unwrap(),
        transport: Transport::Http3,
        get_body: true,
        ca_pem: None,
    };
    let (report, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(probe(request), malformed)
    })
    .await
    .expect("HTTP/3 probe did not report its malformed SOCKS greeting");
    let sample = report.unwrap().sample;
    assert_eq!(sample.failed_phase, Some(Phase::SocksHandshake));
    assert_eq!(sample.failure_reason, Some(FailureReason::Failed));
}

pub(super) async fn check_relay_family() {
    let baseline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strategy = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_relay = UdpSocket::bind("[::1]:0").await.unwrap();
    let v4_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = control_request(&baseline, &strategy);
    let (report, baseline_datagram, strategy_datagram) = timeout(Duration::from_secs(8), async {
        tokio::join!(
            compare(request),
            close_probe_control_after_initial(&baseline, &v6_relay),
            close_probe_control_after_initial(&strategy, &v4_relay)
        )
    })
    .await
    .expect("HTTP/3 comparison with cross-family SOCKS relays did not finish");
    let report = report.unwrap();

    assert_eq!(report.transport, Transport::Http3);
    assert_probe_control_eof(&report.baseline, 13, 24, baseline_datagram);
    assert_probe_control_eof(&report.strategy, 25, 12, strategy_datagram);
}

async fn close_probe_control_after_initial(listener: &TcpListener, relay: &UdpSocket) -> u64 {
    let mut control = accept_probe_udp_associate(listener).await;
    let relay_addr = relay.local_addr().unwrap();
    reply_to_probe_udp_associate(&mut control, relay_addr).await;

    let mut datagram = [0; 2048];
    let (length, peer) = relay.recv_from(&mut datagram).await.unwrap();
    assert_eq!(peer.ip(), relay_addr.ip());
    assert_ne!(peer.port(), 0);
    assert!(length >= 10 + 1200, "QUIC Initial was too short: {length}");
    let target_port = 4433_u16.to_be_bytes();
    assert_eq!(
        &datagram[..10],
        &[0, 0, 0, 1, 127, 0, 0, 1, target_port[0], target_port[1]]
    );
    assert_eq!(datagram[10] & 0xf0, 0xc0);
    assert_eq!(&datagram[11..15], &[0, 0, 0, 1]);
    control.shutdown().await.unwrap();
    length as u64
}

fn assert_probe_control_eof(sample: &Sample, tcp_sent: u64, tcp_received: u64, udp_sent: u64) {
    assert_eq!(sample.failed_phase, Some(Phase::QuicHandshake));
    assert_eq!(sample.failure_reason, Some(FailureReason::ConnectionClosed));
    assert_eq!(json!(sample)["failure_reason"], "connection_closed");
    assert_eq!(sample.status, None);
    assert_eq!(sample.body_bytes, None);
    assert_eq!(
        sample.error.as_deref(),
        Some("SOCKS UDP association control connection closed")
    );
    assert!(sample.elapsed_ms < 5000, "{sample:?}");
    assert_eq!(sample.socks_traffic.tcp_sent_bytes, tcp_sent);
    assert_eq!(sample.socks_traffic.tcp_received_bytes, tcp_received);
    assert!(
        sample.socks_traffic.udp_sent_bytes >= udp_sent,
        "{sample:?}"
    );
    assert_eq!(sample.socks_traffic.udp_received_bytes, 0);
}

fn repeat_proxy(proxy_addr: std::net::SocketAddr, silent: &tokio::net::UdpSocket) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"network": "udp"},
                "anti_dpi": "repeat",
                "override_address": silent.local_addr().unwrap(),
            }],
        },
    ])
}

async fn receive_discovery(
    first: &tokio::net::TcpListener,
    target: std::net::SocketAddr,
    relay: &tokio::net::UdpSocket,
) -> tokio::net::TcpStream {
    let mut control = accept_probe_udp_associate(first).await;
    reply_to_probe_udp_associate(&mut control, target).await;
    let expected =
        encode_udp_datagram(&SocksDestination::Ip(target), &voice_ip_discovery_request()).unwrap();
    let mut buffer = [0; 128];
    let (length, peer) = relay.recv_from(&mut buffer).await.unwrap();
    assert_eq!(peer.ip(), target.ip());
    assert_eq!(&buffer[..length], expected.as_slice());
    control
}

async fn reject(strategy: &tokio::net::TcpListener) {
    let mut control = accept_probe_udp_associate(strategy).await;
    control
        .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
}

fn discovery_request(
    target: std::net::SocketAddr,
    first: &tokio::net::TcpListener,
    second: &tokio::net::TcpListener,
) -> DiscordDiscoveryProbeRequest {
    DiscordDiscoveryProbeRequest {
        target,
        ssrc: DISCOVERY_SSRC,
        baseline: first.local_addr().unwrap(),
        strategy: second.local_addr().unwrap(),
    }
}

async fn reject_greeting(strategy: &tokio::net::TcpListener) {
    let mut control = accept_probe_greeting(strategy).await;
    control.write_all(&[4, 0xff]).await.unwrap();
    assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
}
