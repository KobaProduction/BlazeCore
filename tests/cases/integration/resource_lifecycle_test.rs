use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use blazecore_test_support::port_helper::PortHelper;
#[cfg(target_os = "linux")]
use blazecore_test_support::socks5::Socks5UdpAssociation;
use blazecore_test_support::test_fixture::ProcessGuard;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

fn start_process(
    config: &str,
    reload: bool,
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile, u32)> {
    start_process_with_limits(config, reload, serde_json::json!({"reload_grace_secs":6}))
}

fn start_process_with_limits(
    config: &str,
    reload: bool,
    limits: serde_json::Value,
) -> io::Result<(ProcessGuard, tempfile::NamedTempFile, u32)> {
    let file = lifecycle_config(config, limits)?;
    let binary = std::env::var_os("BLAZECORE_TEST_BLAZECORE_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_blazecore").into());
    let mut command = Command::new(binary);
    command
        .args(["-t", "1"])
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if !reload {
        command.arg("--no-reload");
    }
    command.arg(file.path());
    let child = command.spawn()?;
    let pid = child.id();
    Ok((ProcessGuard::new(child, "lifecycle-blazecore"), file, pid))
}

fn lifecycle_config(
    config: &str,
    limits: serde_json::Value,
) -> io::Result<tempfile::NamedTempFile> {
    let records = serde_json::from_str(config).map_err(io::Error::other)?;
    let mut document = blazecore_test_support::config::document(&records);
    document["settings"] = limits;
    let mut file = tempfile::Builder::new().suffix(".json").tempfile()?;
    file.write_all(document.to_string().as_bytes())?;
    file.flush()?;
    Ok(file)
}

async fn round_trip(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    timeout(Duration::from_secs(2), async {
        stream.write_all(message).await?;
        let mut reply = vec![0; message.len()];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply, message);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn default_admission_exceeds_previous_connection_and_stream_caps() -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, proxy_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let config = format!(
        include_str!(
            "resource_lifecycle_test/tcp_reload_drains_existing_connections_within_grace.json.in"
        ),
        proxy_port = proxy_port,
        echo_port = echo_port
    );
    let (_process, _config, _) = start_process(&config, false)?;
    ports.wait_for_all_ports().await?;
    check_default_capacity(proxy_port).await
}

#[tokio::test]
async fn json_connection_limit_rejects_new_work_without_closing_existing_work() -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, proxy_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let config = format!(
        include_str!(
            "resource_lifecycle_test/tcp_reload_drains_existing_connections_within_grace.json.in"
        ),
        proxy_port = proxy_port,
        echo_port = echo_port
    );
    let (_process, _config, _) =
        start_process_with_limits(&config, false, serde_json::json!({"max_connections":2}))?;
    ports.wait_for_all_ports().await?;
    let connections = timeout(Duration::from_secs(3), fill_capacity(proxy_port)).await??;
    let mut rejected = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
    let mut byte = [0];
    let result = timeout(Duration::from_secs(2), rejected.read(&mut byte)).await?;
    assert!(matches!(result, Ok(0) | Err(_)));
    check_replacement(proxy_port, connections, byte).await
}

#[tokio::test]
async fn tcp_reload_drains_existing_connections_within_grace() -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, proxy_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let config = format!(
        include_str!(
            "resource_lifecycle_test/tcp_reload_drains_existing_connections_within_grace.json.in"
        ),
        proxy_port = proxy_port,
        echo_port = echo_port
    );
    let (_process, file, _) = start_process(&config, true)?;
    ports.wait_for_all_ports().await?;
    let mut existing = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
    round_trip(&mut existing, b"before reload").await?;
    let replacement_port = change_port(&file)?;
    round_trip(&mut existing, b"during reload").await?;
    after_reload(replacement_port, existing).await
}

#[tokio::test]
async fn hysteria2_control_streams_survive_small_application_caps()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use blazecore_test_support::certs::generate_test_cert_files;

    let (cert, key) = generate_test_cert_files()?;
    let config = client_config(&cert, b"h3")?;
    for limit in [1, 2] {
        stream_limit(limit, &cert, &key, &config).await?;
    }
    Ok(())
}

#[tokio::test]
async fn quic_reload_disconnects_old_connections_and_allows_reconnect()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use blazecore_test_support::certs::generate_test_cert_files;

    let mut ports = PortHelper::new();
    let (_, quic_port) = ports.get_quic_listener_port();
    let (_, readiness_port) = ports.get_localhost_listener_port();
    let (_, echo_port) = ports.get_localhost_listener_port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let (cert, key) = generate_test_cert_files()?;
    let config = quic_config(&cert, &key, quic_port, readiness_port, echo_port)?;
    let (_process, file, _) = start_process(&config, true)?;
    ports.wait_for_all_ports().await?;
    let config = client_config(&cert, b"reload-test")?;
    cycle_connections(config, quic_port, file).await
}

fn quic_config(
    cert: &tempfile::TempPath,
    key: &tempfile::TempPath,
    quic_port: u16,
    readiness_port: u16,
    echo_port: u16,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let config = format!(
        include_str!(
            "resource_lifecycle_test/quic_reload_disconnects_old_connections_and_allows_reconnect.json.in"
        ),
        serde_json::to_string::<std::path::Path>(cert.as_ref())?,
        serde_json::to_string::<std::path::Path>(key.as_ref())?,
        quic_port = quic_port,
        echo_port = echo_port,
        readiness_port = readiness_port,
    );
    Ok(config)
}

#[cfg(target_os = "linux")]
fn process_usage(pid: u32) -> io::Result<(usize, usize)> {
    let descriptors = std::fs::read_dir(format!("/proc/{pid}/fd"))?.count();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    let resident_kib = status
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "VmRSS:")
                .then(|| fields.next()?.parse::<usize>().ok())
                .flatten()
        })
        .ok_or_else(|| io::Error::other("missing process RSS"))?;
    Ok((descriptors, resident_kib))
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn quiet_udp_association_churn_releases_descriptors_and_bounds_rss() -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, port) = ports.get_localhost_listener_port();
    let config = format!(
        include_str!(
            "resource_lifecycle_test/quiet_udp_association_churn_releases_descriptors_and_bounds_rss.json.in"
        ),
        port = port
    );
    let (_process, _config, pid) = start_process(&config, false)?;
    ports.wait_for_all_ports().await?;
    timeout(Duration::from_secs(10), churn(port, 64)).await??;
    sleep(Duration::from_millis(100)).await;
    check_usage(port, pid).await
}

fn client_config(
    cert: &std::path::Path,
    alpn: &[u8],
) -> Result<quinn::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    use std::sync::Arc;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(cert)? {
        roots.add(cert?)?;
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    Ok(client_config)
}
fn stream_limit_config(
    cert: &std::path::Path,
    key: &std::path::Path,
    quic_port: u16,
    readiness_port: u16,
) -> String {
    format!(
        include_str!(
            "resource_lifecycle_test/hysteria2_control_streams_survive_small_application_caps.json.in"
        ),
        serde_json::json!(cert),
        serde_json::json!(key),
        quic_port = quic_port,
        readiness_port = readiness_port,
    )
}
async fn stream_limit(
    limit: u32,
    cert: &std::path::Path,
    key: &std::path::Path,
    client_config: &quinn::ClientConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ports = PortHelper::new();
    let (_, quic_port) = ports.get_quic_listener_port();
    let (_, readiness_port) = ports.get_localhost_listener_port();
    let config = stream_limit_config(cert, key, quic_port, readiness_port);
    let (_process, _config, _) = start_process_with_limits(
        &config,
        false,
        serde_json::json!({"max_streams_per_connection":limit}),
    )?;
    ports.wait_for_all_ports().await?;
    authenticate_limit(limit, quic_port, client_config).await
}
async fn authenticate_limit(
    limit: u32,
    quic_port: u16,
    client_config: &quinn::ClientConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config.clone());
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(([127, 0, 0, 1], quic_port).into(), "test.local")?,
    )
    .await??;
    let response = authenticate(connection).await?;
    assert_eq!(response.status().as_u16(), 233, "stream cap {limit}");
    assert_eq!(response.headers()["Hysteria-CC-RX"], "auto");
    Ok(())
}
async fn authenticate(
    connection: quinn::Connection,
) -> Result<http::Response<()>, Box<dyn std::error::Error + Send + Sync>> {
    let setup = h3::client::new(h3_quinn::Connection::new(connection));
    let (mut driver, mut requests) = timeout(Duration::from_secs(5), setup).await??;
    let request = auth_request()?;
    let response = timeout(Duration::from_secs(5), async {
        tokio::select! {
            _result = async {
                let mut stream = requests.send_request(request).await?;
                stream.finish().await?;
                stream.recv_response().await
            } => _result.map_err(io::Error::other),
            _error = std::future::poll_fn(|cx| driver.poll_close(cx)) => {
                Err(io::Error::other(_error))
            }
        }
    })
    .await??;
    Ok(response)
}
fn auth_request() -> Result<http::Request<()>, http::Error> {
    http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", "test-password")
        .body(())
}

type QuicStream = (
    quinn::Endpoint,
    quinn::Connection,
    quinn::SendStream,
    quinn::RecvStream,
);
async fn connect_quic(
    config: &quinn::ClientConfig,
    quic_port: u16,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config.clone());
    let connection = timeout(
        Duration::from_secs(3),
        endpoint
            .connect(([127, 0, 0, 1], quic_port).into(), "test.local")
            .unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    (endpoint, connection)
}
async fn active_streams(
    config: &quinn::ClientConfig,
    quic_port: u16,
) -> Result<Vec<QuicStream>, Box<dyn std::error::Error + Send + Sync>> {
    let mut old = Vec::new();
    for _ in 0..4 {
        let (endpoint, connection) = connect_quic(config, quic_port).await;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"before").await?;
        let mut reply = [0; 6];
        timeout(Duration::from_secs(2), recv.read_exact(&mut reply)).await??;
        assert_eq!(&reply, b"before");
        old.push((endpoint, connection, send, recv));
    }
    Ok(old)
}
async fn cycle_connections(
    config: quinn::ClientConfig,
    quic_port: u16,
    file: tempfile::NamedTempFile,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let old = active_streams(&config, quic_port).await?;
    let mut changed = std::fs::read_to_string(file.path())?;
    changed.push('\n');
    std::fs::write(file.path(), changed)?;
    for (_, connection, _, _) in &old {
        let closed = timeout(Duration::from_secs(10), connection.closed()).await?;
        assert!(matches!(
            closed,
            quinn::ConnectionError::ApplicationClosed(_)
        ));
    }
    drop(old);
    sleep(Duration::from_millis(3200)).await;
    check_reconnect(&config, quic_port).await
}
async fn check_reconnect(
    config: &quinn::ClientConfig,
    quic_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for _ in 0..12 {
        let (_endpoint, connection) = connect_quic(config, quic_port).await;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"after").await?;
        let mut reply = [0; 5];
        timeout(Duration::from_secs(2), recv.read_exact(&mut reply)).await??;
        assert_eq!(&reply, b"after");
        connection.close(0u32.into(), b"done");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn churn(port: u16, count: usize) -> io::Result<()> {
    for _ in 0..count {
        drop(Socks5UdpAssociation::connect("127.0.0.1", port).await?);
    }
    io::Result::Ok(())
}
#[cfg(target_os = "linux")]
async fn check_usage(port: u16, pid: u32) -> io::Result<()> {
    let baseline = process_usage(pid)?;
    for _ in 0..2 {
        timeout(Duration::from_secs(20), churn(port, 512)).await??;
        timeout(Duration::from_secs(3), async {
            while process_usage(pid)?.0 > baseline.0 + 2 {
                sleep(Duration::from_millis(20)).await;
            }
            io::Result::Ok(())
        })
        .await??;
    }
    let final_usage = process_usage(pid)?;
    eprintln!("UDP churn: warm={baseline:?}, final={final_usage:?} (FDs, RSS KiB)");
    // Allow allocator caching; the former leak retained 64 KiB and a socket per association.
    assert!(
        final_usage.1 <= baseline.1 + 16 * 1024,
        "RSS kept growing after quiet association churn"
    );
    Ok(())
}

#[path = "resource_lifecycle_test/connections.rs"]
mod connections;
use connections::*;
