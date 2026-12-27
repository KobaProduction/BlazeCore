use super::invalid_protocols::invalid_protocol_configs;
use super::*;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;

pub(super) async fn drain_tcp() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let address = available_address();
    let valid = forward(address, echo.local_addr());
    std::fs::write(&path, &valid).unwrap();
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let mut existing = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut existing).await;
    let mismatched_identity = wrong_identity(address);
    let mut invalid_configs = invalid_identities(address, mismatched_identity);
    add_failing_dns(&mut invalid_configs, &valid);
    retain_traffic(invalid_configs, &path, address, &mut existing, &mut child).await;
    replace_and_drain(&path, valid, address, &mut existing, &mut child).await;
}

fn invalid_identities(address: std::net::SocketAddr, mismatched_identity: String) -> Vec<String> {
    let mut invalid_configs = vec![
        r#"{"version":1,"inbounds":["#.to_owned(),
        format!(
            include_str!("templates/process/missing_tls.json.in"),
            address = address
        ),
        format!(
            include_str!("templates/process/invalid_tls.json.in"),
            address = address
        ),
        mismatched_identity,
    ];
    invalid_configs.extend(invalid_protocol_configs(address));
    invalid_configs
}

fn add_failing_dns(invalid_configs: &mut Vec<String>, valid: &str) {
    if cfg!(target_os = "linux") {
        let mut failing: serde_json::Value = serde_json::from_str(valid).unwrap();
        failing["dns"]["groups"]["failing"] = serde_json::json!({
            "servers":[{"url":"udp://127.0.0.1",
                        "client_chain":{"address":"127.0.0.1:443","transport":"quic",
                                        "bind_interface":"blazecore-missing-interface","protocol":{"type":"socks"}}}]
        });
        invalid_configs.push(failing.to_string());
    }
}

async fn retain_traffic(
    invalid_configs: Vec<String>,
    path: &std::path::Path,
    address: std::net::SocketAddr,
    existing: &mut tokio::net::TcpStream,
    child: &mut Process,
) {
    for invalid in invalid_configs {
        std::fs::write(path, invalid).unwrap();
        child.signal(libc::SIGHUP);
        child.wait_for("Reload rejected").await;
        roundtrip(existing).await;
        roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    }
}

async fn replace_and_drain(
    path: &std::path::Path,
    valid: String,
    address: std::net::SocketAddr,
    existing: &mut tokio::net::TcpStream,
    child: &mut Process,
) {
    std::fs::write(path, valid).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    roundtrip(existing).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    let result = timeout(Duration::from_secs(4), existing.read_u8())
        .await
        .unwrap();
    assert!(result.is_err());
    child.signal(libc::SIGTERM);
    assert_eq!(child.exit().await.code(), Some(0));
}

pub(super) async fn connection_budget() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let address = available_address();
    let config = |limit| budget_config(address, echo.local_addr(), limit);
    std::fs::write(&path, config(1)).unwrap();
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let mut draining = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut draining).await;
    assert_rejected(address).await;
    reject_invalid_budget(&path, address, &mut child, &mut draining, &config).await;
    reject_unbound_budget(&path, address, &mut child, &mut draining, &config).await;
    let mut current = increase_budget(&path, address, &mut child, draining, &config).await;
    await_released_permit(address).await;
    roundtrip(&mut current).await;
    child.signal(libc::SIGTERM);
    assert_eq!(child.exit().await.code(), Some(0));
}

async fn reject_invalid_budget(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    child: &mut Process,
    draining: &mut tokio::net::TcpStream,
    config: &impl Fn(usize) -> String,
) {
    // A rejected candidate's larger budget is never applied.
    std::fs::write(
        path,
        config(2).replace(r#""type": "forward""#, r#""type": "unknown""#),
    )
    .unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Reload rejected").await;
    assert_rejected(address).await;
    roundtrip(draining).await;
}

async fn reject_unbound_budget(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    child: &mut Process,
    draining: &mut tokio::net::TcpStream,
    config: &impl Fn(usize) -> String,
) {
    // Activation applies the candidate cap, then fails after starting its TCP listener.
    let mut invalid: serde_json::Value = serde_json::from_str(&config(2)).unwrap();
    invalid["inbounds"]["socket"] = serde_json::json!({
        "path":path.parent().unwrap().join("missing/listener.sock"),
        "protocol":{"type":"http"},"routing":"fixture-policy-1"
    });
    std::fs::write(path, invalid.to_string()).unwrap();
    child.signal(libc::SIGHUP);
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    assert_rejected(address).await;
    roundtrip(draining).await;
}

async fn increase_budget(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    child: &mut Process,
    mut draining: tokio::net::TcpStream,
    config: &impl Fn(usize) -> String,
) -> tokio::net::TcpStream {
    // The accepted generation's budget still counts the previous generation's flow.
    std::fs::write(path, config(2)).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    let mut current = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut current).await;
    assert_rejected(address).await;
    roundtrip(&mut draining).await;

    // Closing the draining flow returns its permit.
    drop(draining);
    current
}

async fn await_released_permit(address: std::net::SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(b"still serving").await.unwrap();
        let mut response = [0; 13];
        if timeout(Duration::from_secs(1), stream.read_exact(&mut response))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            assert_eq!(&response, b"still serving");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the drained flow's permit was not released"
        );
    }
}

fn wrong_identity(address: std::net::SocketAddr) -> String {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    blazecore_test_support::config::to_string(&serde_json::json!([{
        "address": address.to_string(),
        "protocol": {"type": "tls", "tls_targets": {"localhost": {
            "cert": cert.cert.pem(),
            "key": other.signing_key.serialize_pem(),
            "protocol": {"type": "http"}
        }}}
    }]))
    .unwrap()
}

async fn assert_rejected(address: SocketAddr) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let _ = stream.write_all(b"over budget").await;
    let result = timeout(Duration::from_secs(5), stream.read_u8())
        .await
        .unwrap();
    assert!(result.is_err(), "an over-budget connection was served");
}

fn budget_config(address: SocketAddr, target: SocketAddr, max_connections: usize) -> String {
    format!(
        include_str!("templates/process/budget.json.in"),
        target,
        max_connections = max_connections,
        address = address
    )
}
