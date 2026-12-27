/// Realistic mosh-like test for XUDP with hostname resolution
///
/// This test closely simulates the real mosh scenario:
/// 1. Client uses sing-box with XUDP enabled
/// 2. Sends to "localhost" hostname (not IP)
/// 3. blazecore server resolves and forwards UDP
/// 4. UDP echo server responds
/// 5. Response should come back through XUDP to client
///
/// This should catch any issues with hostname resolution or session management.
use blazecore_test_support as common;

use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server_with_suffix;
use common::vless::{VlessDestination, VlessUdpClient, parse_uuid};

use std::path::Path;
use std::time::Duration;
use tokio::net::TcpStream;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

use common::certs::generate_test_cert_files as generate_test_cert;

/// Test XUDP with localhost hostname - should work perfectly
#[tokio::test]
async fn test_xudp_with_localhost_hostname() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let (core_ip, core_port) = port_helper.get_listener_port();
    let (peer_ip, peer_port) = port_helper.get_listener_port();
    let (_v6, _v4, udp_echo_port) = localhost_echoes().await?;
    log_ports(core_port, peer_port, udp_echo_port);

    let (cert, key) = generate_test_cert()?;
    let blazecore_config = core_config(&core_ip, core_port, &cert, &key);
    let singbox_config = peer_config(&core_ip, core_port, &peer_ip, peer_port);

    let (_blazecore_guard, _blazecore_config_file) = start_blazecore_server(&blazecore_config)?;

    let (_singbox_guard, _singbox_config_file) = start_singbox_server(&singbox_config)?;

    // Wait for both servers to be ready
    port_helper.wait_for_all_ports().await?;
    check_mosh(peer_ip, peer_port, udp_echo_port).await
}

async fn localhost_echoes() -> common::TestResult<(
    common::test_servers::TestServer,
    common::test_servers::TestServer,
    u16,
)> {
    let echo_v6 = start_udp_echo_server_with_suffix("::1", 0, b" [ECHOED]").await?;
    let udp_echo_port = echo_v6.local_addr().port();
    let _echo_v4 =
        start_udp_echo_server_with_suffix("127.0.0.1", udp_echo_port, b" [ECHOED]").await?;
    Ok((echo_v6, _echo_v4, udp_echo_port))
}

fn core_config(
    blazecore_vless_ip: &str,
    blazecore_vless_port: u16,
    cert_temp_path: &tempfile::TempPath,
    key_temp_path: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("vless_integration/vision_tls_server.json.in"),
        blazecore_vless_ip,
        blazecore_vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_temp_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_temp_path)),
        TEST_UUID
    )
}

fn peer_config(
    blazecore_vless_ip: &str,
    blazecore_vless_port: u16,
    singbox_vless_ip: &str,
    singbox_vless_port: u16,
) -> String {
    format!(
        include_str!("vless_xudp_integration/blazecore_vless_vision_xudp_udp_echo_singbox.json.in"),
        singbox_vless_ip,
        singbox_vless_port,
        TEST_UUID,
        blazecore_vless_ip,
        blazecore_vless_port,
        TEST_UUID
    )
}

fn log_ports(blazecore_vless_port: u16, singbox_vless_port: u16, udp_echo_port: u16) {
    eprintln!(
        "[TEST] Using ports: blazecore VLESS={}, sing-box VLESS inbound={}, UDP Echo={}",
        blazecore_vless_port, singbox_vless_port, udp_echo_port
    );

    eprintln!(
        "[TEST] Started UDP echo servers on localhost:{}",
        udp_echo_port
    );
}

async fn check_mosh(
    singbox_vless_ip: String,
    singbox_vless_port: u16,
    udp_echo_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("[TEST] Connecting to sing-box VLESS inbound...");
    let stream = TcpStream::connect(format!("{}:{}", singbox_vless_ip, singbox_vless_port)).await?;
    let mut client = VlessUdpClient::connect(
        stream,
        parse_uuid(TEST_UUID)?,
        VlessDestination::Domain("localhost".to_string(), udp_echo_port),
    )
    .await?;

    // Send test message
    let test_message = b"Hello mosh!";
    eprintln!(
        "[TEST] Sending UDP packet: {:?}",
        std::str::from_utf8(test_message)
    );
    client.send_packet(test_message).await?;
    let response = client.recv_packet(Duration::from_secs(5)).await?;
    assert_eq!(response, b"Hello mosh! [ECHOED]");
    Ok(())
}
