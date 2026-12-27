use super::*;

pub(super) async fn quic_readiness() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    let echo = start_echo().await;
    let (child, config) = launch_quic(&path, address, echo.local_addr()).await;
    rotate(child, address, config).await;
}

pub(super) async fn interrupt_dns() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_echo().await;
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let valid = forward(address, echo.local_addr());
    std::fs::write(&path, &valid).unwrap();
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    await_dns(&path, &valid, &mut child, &blackhole).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    assert_interrupted(&mut child).await;
}

async fn await_dns(
    path: &std::path::Path,
    valid: &str,
    child: &mut Process,
    blackhole: &tokio::net::UdpSocket,
) {
    let mut pending: serde_json::Value = serde_json::from_str(valid).unwrap();
    // An unused DNS group is lazy. A new, uncached rule source must resolve
    // its hostname before this candidate can replace the active listeners.
    pending["routing"]["fixture-policy-1"]["rules"] = serde_json::json!([{
        "match": {
            "url": "https://pending.example.org/rules.json",
            "download": {
                "client_chain": "direct",
                "bootstrap_url": format!("udp://{}", blackhole.local_addr().unwrap())
            }
        },
        "action": {"type": "reject"}
    }]);
    std::fs::write(path, pending.to_string()).unwrap();
    child.signal(libc::SIGHUP);
    await_bootstrap_query(blackhole).await;
}

async fn await_bootstrap_query(blackhole: &tokio::net::UdpSocket) {
    let mut packet = [0; 512];
    let len = timeout(Duration::from_secs(3), blackhole.recv(&mut packet))
        .await
        .expect("reload did not start the rule bootstrap lookup")
        .unwrap();
    let message = hickory_resolver::proto::op::Message::from_vec(&packet[..len]).unwrap();
    let name = message.queries[0].name().to_string();
    assert!(name.eq_ignore_ascii_case("pending.example.org."), "{name}");
}

async fn assert_interrupted(child: &mut Process) {
    child.signal(libc::SIGTERM);
    assert_eq!(
        timeout(Duration::from_secs(2), child.exit())
            .await
            .unwrap()
            .code(),
        Some(0)
    );
}

pub(super) async fn replacement_bind() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let echo = start_echo().await;
    let (address_reservation, address) = reserve_address();
    let (candidate_reservation, candidate_address) = reserve_address();
    let config = forward(address, echo.local_addr());
    std::fs::write(&path, &config).unwrap();
    drop(address_reservation);
    let mut active = start_active(&path, address).await;
    let candidate = save_conflict(&config, &path, candidate_address, &occupied);
    drop(candidate_reservation);
    assert_retained(&mut active, candidate_address).await;
    activate_candidate(&mut active, &path, candidate, candidate_address).await;
    check_port_released(&mut active.child, address).await;
}

fn save_conflict(
    config: &str,
    path: &std::path::Path,
    candidate_address: std::net::SocketAddr,
    occupied: &std::net::TcpListener,
) -> serde_json::Value {
    let mut candidate: serde_json::Value = serde_json::from_str(config).unwrap();
    let http = |address: SocketAddr| {
        serde_json::json!({
            "listen":address, "protocol":{"type":"http"}, "routing":"fixture-policy-1"
        })
    };
    candidate["inbounds"]["candidate"] = http(candidate_address);
    candidate["inbounds"]["occupied"] = http(occupied.local_addr().unwrap());
    std::fs::write(path, candidate.to_string()).unwrap();
    candidate
}

async fn assert_retained(active: &mut Active, candidate_address: std::net::SocketAddr) {
    active.child.signal(libc::SIGHUP);
    active
        .child
        .wait_for("Reload rejected; current servers retained")
        .await;
    roundtrip(&mut active.retained).await;
    roundtrip(&mut TcpStream::connect(active.address).await.unwrap()).await;
    drop(std::net::TcpListener::bind(candidate_address).unwrap());
}

async fn activate_candidate(
    active: &mut Active,
    path: &std::path::Path,
    mut candidate: serde_json::Value,
    candidate_address: SocketAddr,
) {
    candidate["inbounds"]
        .as_object_mut()
        .unwrap()
        .remove("occupied");
    std::fs::write(path, candidate.to_string()).unwrap();
    active.child.signal(libc::SIGHUP);
    active.child.wait_for("Servers ready").await;
    roundtrip(&mut active.retained).await;
    roundtrip(&mut TcpStream::connect(active.address).await.unwrap()).await;
    TcpStream::connect(candidate_address).await.unwrap();
}

async fn check_port_released(child: &mut Process, address: std::net::SocketAddr) {
    child.signal(libc::SIGTERM);
    assert_eq!(child.exit().await.code(), Some(0));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(address).unwrap();
    socket.listen(128).unwrap();
}

pub(super) async fn partial_quic() {
    for cancel in [false, true] {
        run_partial(cancel).await;
    }
}

type QuicFlow = (
    quinn::Endpoint,
    quinn::Connection,
    quinn::SendStream,
    quinn::RecvStream,
);
async fn connect(address: SocketAddr, config: &quinn::ClientConfig) -> QuicFlow {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config.clone());
    let connection = timeout(
        Duration::from_secs(2),
        endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    let mut response = [0; 4];
    timeout(Duration::from_secs(2), recv.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"ping");
    (endpoint, connection, send, recv)
}

async fn launch_quic(
    path: &Path,
    address: SocketAddr,
    target: SocketAddr,
) -> (Process, quinn::ClientConfig) {
    use std::sync::Arc;
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let config = serde_json::json!([{
        "address": address.to_string(), "transport": "quic",
        "quic_settings": {"cert": certificate.cert.pem(), "key": certificate.signing_key.serialize_pem(), "num_endpoints": 2},
        "protocol": {"type": "forward", "target": target.to_string()}
    }]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    let mut child = Process::start(path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    (child, config)
}

async fn rotate(mut child: Process, address: SocketAddr, config: quinn::ClientConfig) {
    let mut old = Vec::new();
    for _ in 0..8 {
        old.push(connect(address, &config).await);
    }
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    for _ in 0..24 {
        let (_endpoint, connection, _send, _recv) = connect(address, &config).await;
        connection.close(0u32.into(), b"done");
    }
    for (_, connection, _, _) in &old {
        assert!(matches!(
            connection.close_reason(),
            Some(quinn::ConnectionError::ApplicationClosed(_))
        ));
    }
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

fn partial_config(
    live: &str,
    target: SocketAddr,
    partial: SocketAddr,
    blocked: SocketAddr,
) -> serde_json::Value {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let quic = |address: SocketAddr| {
        serde_json::json!({
            "listen": address.to_string(), "transport":"quic",
            "quic_settings":{"cert":certificate.cert.pem(), "key":certificate.signing_key.serialize_pem(), "num_endpoints":1},
            "protocol":{"type":"forward", "target":target.to_string()},
            "routing":"fixture-policy-1"
        })
    };
    let mut candidate: serde_json::Value = serde_json::from_str(live).unwrap();
    candidate["inbounds"]["partial"] = quic(partial);
    candidate["inbounds"]["rejected"] = quic(blocked);
    candidate
}

fn reserve_udp() -> (std::net::UdpSocket, SocketAddr, SocketAddr) {
    let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let partial = reservation.local_addr().unwrap();
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = occupied.local_addr().unwrap();
    drop(reservation);
    (occupied, blocked, partial)
}

async fn retry_partial(
    active: &mut Active,
    path: &Path,
    mut candidate: serde_json::Value,
    partial: SocketAddr,
) {
    active
        .child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    roundtrip(&mut active.retained).await;
    roundtrip(&mut TcpStream::connect(active.address).await.unwrap()).await;
    drop(std::net::UdpSocket::bind(partial).unwrap());
    candidate["inbounds"]
        .as_object_mut()
        .unwrap()
        .remove("rejected");
    std::fs::write(path, candidate.to_string()).unwrap();
    active.child.signal(libc::SIGHUP);
    active.child.wait_for("Servers ready").await;
}

async fn stop_partial(child: &mut Process, address: SocketAddr, partial: SocketAddr) {
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(std::net::UdpSocket::bind(partial).unwrap());
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(address).unwrap();
    socket.listen(128).unwrap();
}

async fn run_partial(cancel: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_echo().await;
    let address = available_address();
    let live = live_config(address, &echo);
    std::fs::write(&path, &live).unwrap();
    let mut active = start_active(&path, address).await;
    let (_occupied, blocked, partial) = reserve_udp();
    let candidate = partial_config(&live, echo.local_addr(), partial, blocked);
    std::fs::write(&path, candidate.to_string()).unwrap();
    active.child.signal(libc::SIGHUP);
    if cancel {
        let marker = format!("QUIC server at {blocked}");
        active.child.wait_for(&marker).await;
    } else {
        retry_partial(&mut active, &path, candidate, partial).await;
    }
    stop_partial(&mut active.child, address, partial).await;
}

async fn start_echo() -> blazecore_test_support::test_servers::TestServer {
    blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap()
}

struct Active {
    retained: TcpStream,
    child: Process,
    address: SocketAddr,
}
async fn start_active(path: &Path, address: SocketAddr) -> Active {
    let mut child = Process::start(path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    Active {
        child,
        retained,
        address,
    }
}

fn live_config(
    address: std::net::SocketAddr,
    echo: &blazecore_test_support::test_servers::TestServer,
) -> String {
    forward(address, echo.local_addr())
        .replace(r#""reload_grace_secs": 2"#, r#""reload_grace_secs": 60"#)
}
