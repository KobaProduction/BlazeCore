/// Integration tests for H2MUX protocol
///
/// Tests h2mux multiplexing with sing-box client and blazecore server.
///
/// H2MUX is sing-box's HTTP/2-based multiplexing protocol that allows
/// multiple proxy streams over a single connection.
///
/// Test Architecture:
/// ==================
/// sing-box SOCKS inbound (with vless+h2mux outbound)
///   -> blazecore VLESS server (with h2mux handler)
///      -> target destination
use blazecore_test_support as common;

use common::certs::generate_test_cert_files;
use common::port_helper::PortHelper;
#[cfg(feature = "optional-peer-tests")]
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::start_blazecore_server;
#[cfg(feature = "optional-peer-tests")]
use common::test_fixture::{ProcessGuard, SingBoxCapability, start_singbox_server_with};
use common::test_servers::start_tcp_eof_echo_server;
#[cfg(feature = "optional-peer-tests")]
use common::test_servers::{start_tcp_stream_echo_server, start_udp_echo_server};

#[cfg(feature = "optional-peer-tests")]
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const TEST_UUID: &str = "a3482e88-686a-4a58-8126-99c9034e4b09";

/// Helper to start a sing-box proxy server
#[cfg(feature = "optional-peer-tests")]
fn start_singbox_server(config: &str) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    start_singbox_server_with(
        config,
        SingBoxCapability::Standard,
        &[("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")],
    )
}

// H2MUX TCP Integration Tests

/// Test h2mux TCP with VLESS: sing-box client -> blazecore server
///
/// This tests basic TCP proxying through h2mux multiplexed connection.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_tcp_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_tcp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let response_str = tcp_response(&proxy, &echo, "H2MUX VLESS TCP Test!").await?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] H2MUX VLESS TCP basic test passed!");
    Ok(())
}

/// Test h2mux with multiple concurrent TCP connections over single mux session
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_tcp_concurrent() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_tcp_concurrent().await?;
    sleep(Duration::from_millis(500)).await;
    for i in 0..5 {
        let msg = format!("H2MUX Concurrent #{}", i);
        tcp_response(&proxy, &echo, &msg).await?;
        eprintln!("[TEST] Connection {} OK", i);
    }

    eprintln!("[TEST] H2MUX VLESS TCP concurrent test passed!");
    Ok(())
}

/// Test h2mux with large data transfer
///
/// This test verifies that h2mux can properly handle large data transfers with
/// correct half-close semantics. The upload must complete with END_STREAM instead of
/// RST_STREAM(CANCEL), allowing the server to send the response before the
/// stream is closed.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_tcp_large_transfer() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (tcp_echo_ip, tcp_echo_port)) =
        start_vless_tcp_concurrent().await?;
    sleep(Duration::from_millis(500)).await;

    // Generate 64KB of test data
    let payload: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();

    let response = send_tcp_via_socks5(
        &singbox_socks_ip,
        singbox_socks_port,
        &tcp_echo_ip,
        tcp_echo_port,
        &payload,
    )
    .await?;
    check_large_transfer(payload, response)
}

// H2MUX UDP Integration Tests

/// Test h2mux UDP with VLESS: sing-box client -> blazecore server
///
/// This tests UDP proxying through h2mux multiplexed connection.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_udp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let (association, target) = associate(&proxy, &echo).await?;
    check_datagram(&association, target, "H2MUX VLESS UDP Test!").await?;

    eprintln!("[TEST] H2MUX VLESS UDP basic test passed!");
    Ok(())
}

/// Test h2mux UDP with multiple packets
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_udp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let (association, target) = associate(&proxy, &echo).await?;
    for i in 0..5 {
        let msg = format!("H2MUX UDP Packet #{}", i);
        check_datagram(&association, target, &msg).await?;
        eprintln!("[TEST] Packet {} OK", i);
    }

    eprintln!("[TEST] H2MUX VLESS UDP multiple packets test passed!");
    Ok(())
}

/// Test h2mux UDP packet_addr with a hostname destination.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_hostname_destination() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), udp_echo_port) =
        start_vless_udp_hostname_destination().await?;
    sleep(Duration::from_millis(500)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;

    let response = association
        .send_to_hostname("localhost", udp_echo_port, b"H2MUX Hostname Packet")
        .await?;

    let response_str = std::str::from_utf8(&response)?;
    assert!(response_str.contains("H2MUX Hostname Packet"));
    assert!(response_str.ends_with(" [ECHO]"));

    Ok(())
}

/// Test h2mux UDP to multiple destinations
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_multi_destination() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (ip, port), first, second) = start_vless_udp_multi_destination().await?;
    sleep(Duration::from_millis(500)).await;
    let association = Socks5UdpAssociation::connect(&ip, port).await?;
    for ((host, port), msg) in [(first, "H2MUX Dest 1!"), (second, "H2MUX Dest 2!")] {
        let target: SocketAddr = format!("{host}:{port}").parse()?;
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert!(std::str::from_utf8(&response)?.contains(msg));
    }

    eprintln!("[TEST] H2MUX VLESS UDP multi-destination test passed!");
    Ok(())
}

// H2MUX Mixed TCP/UDP Tests

/// Test h2mux with both TCP and UDP streams over same mux session
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_mixed_tcp_udp() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo, (udp_echo_ip, udp_echo_port)) = start_vless_mixed_tcp_udp().await?;
    sleep(Duration::from_millis(500)).await;
    tcp_response(&proxy, &echo, "H2MUX TCP Message").await?;
    eprintln!("[TEST] TCP via h2mux OK");

    // Test UDP (using same mux session)
    let association = Socks5UdpAssociation::connect(&proxy.0, proxy.1).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let udp_response = association.send_to(target, b"H2MUX UDP Message").await?;
    let udp_response_str = std::str::from_utf8(&udp_response)?;
    assert!(udp_response_str.contains("H2MUX UDP Message"));
    eprintln!("[TEST] UDP via h2mux OK");
    tcp_response(&proxy, &echo, "H2MUX TCP Message 2").await?;
    eprintln!("[TEST] TCP via h2mux (second request) OK");

    eprintln!("[TEST] H2MUX VLESS mixed TCP/UDP test passed!");
    Ok(())
}

// H2MUX Edge Cases

/// Test that h2mux UDP is rejected when udp_enabled is false
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_disabled() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_vless_udp_disabled().await?;
    sleep(Duration::from_millis(500)).await;

    // Try UDP ASSOCIATE - should work but actual UDP should fail/timeout
    let associate_result =
        Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await;
    if let Ok(association) = associate_result {
        let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
        let result = timeout(Duration::from_secs(3), association.send_to(target, b"Test")).await;
        assert!(
            !matches!(result, Ok(Ok(_))),
            "UDP was not rejected when udp_enabled=false!"
        );
    }

    eprintln!("[TEST] H2MUX VLESS UDP disabled test passed (UDP correctly rejected)!");
    Ok(())
}

// H2MUX Shadowsocks Tests

#[cfg(feature = "optional-peer-tests")]
const TEST_SS_PASSWORD: &str = "test-shadowsocks-password";

/// Test h2mux TCP with Shadowsocks: sing-box client -> blazecore server
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_shadowsocks_tcp_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_shadowsocks_tcp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let response_str = tcp_response(&proxy, &echo, "H2MUX Shadowsocks TCP Test!").await?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] H2MUX Shadowsocks TCP basic test passed!");
    Ok(())
}

/// Test h2mux UDP with Shadowsocks: sing-box client -> blazecore server
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_shadowsocks_udp_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_shadowsocks_udp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let (association, target) = associate(&proxy, &echo).await?;
    check_datagram(&association, target, "H2MUX Shadowsocks UDP Test!").await?;

    eprintln!("[TEST] H2MUX Shadowsocks UDP basic test passed!");
    Ok(())
}

// H2MUX Trojan Tests

#[cfg(feature = "optional-peer-tests")]
const TEST_TROJAN_PASSWORD: &str = "test-trojan-password";

/// Test h2mux TCP with Trojan: sing-box client -> blazecore server
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_trojan_tcp_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_trojan_tcp_basic().await?;
    sleep(Duration::from_millis(500)).await;
    let response_str = tcp_response(&proxy, &echo, "H2MUX Trojan TCP Test!").await?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] H2MUX Trojan TCP basic test passed!");
    Ok(())
}

// H2MUX with Padding Tests

/// Test h2mux with padding enabled (Version 1 protocol)
///
/// This tests that the padding layer correctly wraps the first 16 read/write
/// operations with random padding data.
///
/// sing-box client sends padding request, blazecore server applies padding layer.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_tcp_with_padding() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_tcp_with_padding().await?;
    sleep(Duration::from_millis(500)).await;
    for i in 0..20 {
        let msg = format!("H2MUX Padding Test #{}", i);
        tcp_response(&proxy, &echo, &msg).await?;
        eprintln!("[TEST] Request {} with padding OK", i);
    }

    eprintln!("[TEST] H2MUX VLESS TCP with padding test passed!");
    Ok(())
}

/// Test h2mux UDP with padding enabled
///
/// sing-box client sends padding request, blazecore server applies padding layer.
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_vless_udp_with_padding() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_udp_with_padding().await?;
    sleep(Duration::from_millis(500)).await;
    let (association, target) = associate(&proxy, &echo).await?;
    for i in 0..5 {
        let msg = format!("H2MUX UDP Padding #{}", i);
        check_datagram(&association, target, &msg).await?;
        eprintln!("[TEST] UDP packet {} with padding OK", i);
    }

    eprintln!("[TEST] H2MUX VLESS UDP with padding test passed!");
    Ok(())
}

// H2MUX Client-Side Tests
//
// These tests verify blazecore acting as an h2mux CLIENT connecting to an h2mux-enabled server.
// Architecture:
//   test client -> blazecore (socks5 + h2mux outbound) -> blazecore (vless + h2mux server) -> echo server

/// Test h2mux config parsing
#[tokio::test]
async fn test_h2mux_client_config_parsing() {
    use blazecore::config::{ClientGroupMember, Config, ConfigSelection};

    let document = include_str!("h2mux_integration/client.json");
    let file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::fs::write(file.path(), document).unwrap();
    let path = file.path().to_str().unwrap().to_owned();
    let configs = blazecore::config::load_configs(&[path]).await.unwrap();
    let outbound = configs
        .iter()
        .find_map(|config| match config {
            Config::ClientConfigGroup(group) if group.client_group == "h2mux" => Some(group),
            _ => None,
        })
        .expect("expected the named outbound");
    let ClientGroupMember::Client(ConfigSelection::Config(client)) =
        outbound.client_chains.iter().next().unwrap()
    else {
        panic!("expected one outbound client");
    };
    assert_client_settings(&client.protocol);
}

/// Test blazecore as h2mux client connecting to blazecore h2mux server
#[tokio::test]
async fn test_h2mux_blazecore_client_to_blazecore_server() -> Result<(), Box<dyn std::error::Error>>
{
    let (_servers, proxy, echo) = start_to_blazecore_server().await?;
    sleep(Duration::from_millis(500)).await;
    let response_str = tcp_response(&proxy, &echo, "H2MUX Client Test Message").await?;
    eprintln!("[TEST] Response: {}", response_str);
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] H2MUX blazecore client to blazecore server test passed!");
    Ok(())
}

/// Test h2mux client with multiple concurrent connections
#[tokio::test]
async fn test_h2mux_client_concurrent_streams() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_client_concurrent_streams().await?;
    sleep(Duration::from_millis(500)).await;

    // Send multiple concurrent requests
    let mut handles = Vec::new();
    for i in 0..5 {
        handles.push(tokio::spawn(concurrent_request(
            proxy.clone(),
            echo.clone(),
            i,
        )));
    }

    // Wait for all requests to complete
    for handle in handles {
        handle.await?;
    }

    eprintln!("[TEST] H2MUX client concurrent streams test passed!");
    Ok(())
}

// Additional coverage tests for all client/server combinations

/// Test blazecore h2mux client connecting to blazecore h2mux server WITH padding enabled
#[tokio::test]
async fn test_h2mux_blazecore_client_to_blazecore_server_with_padding()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_to_blazecore_server_with_padding().await?;
    sleep(Duration::from_millis(500)).await;
    for i in 0..20 {
        let msg = format!("BlazeCore-to-BlazeCore Padding Test #{}", i);
        tcp_response(&proxy, &echo, &msg).await?;
    }

    eprintln!("[TEST] H2MUX blazecore client to blazecore server with padding test passed!");
    Ok(())
}

/// Test blazecore h2mux client connecting to sing-box h2mux server (without padding)
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_blazecore_client_to_singbox_server() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (blazecore_proxy_ip, blazecore_proxy_port), (tcp_echo_ip, tcp_echo_port)) =
        start_to_singbox_server().await?;
    sleep(Duration::from_millis(500)).await;

    let msg = b"Hello from blazecore client to sing-box server!";
    let response = send_tcp_stream_via_socks5(
        &blazecore_proxy_ip,
        blazecore_proxy_port,
        &tcp_echo_ip,
        tcp_echo_port,
        msg,
    )
    .await?;

    assert_eq!(response, msg);

    eprintln!("[TEST] H2MUX blazecore client to sing-box server test passed!");
    Ok(())
}

/// Test blazecore h2mux client connecting to sing-box h2mux server WITH padding
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn test_h2mux_blazecore_client_to_singbox_server_with_padding()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_to_singbox_server_with_padding().await?;
    sleep(Duration::from_millis(500)).await;

    // Send multiple requests to exercise padding (first 16 ops are padded)
    for i in 0..20 {
        let msg = format!("BlazeCore-to-Singbox Padding Test #{}", i);
        let response =
            send_tcp_stream_via_socks5(&proxy.0, proxy.1, &echo.0, echo.1, msg.as_bytes()).await?;

        assert_eq!(response, msg.as_bytes());
    }

    eprintln!("[TEST] H2MUX blazecore client to sing-box server with padding test passed!");
    Ok(())
}

type RelayAddress = (String, u16);
struct Servers {
    _proxies: Vec<(
        blazecore_test_support::process::ProcessGuard,
        tempfile::NamedTempFile,
    )>,
    _certs: Vec<tempfile::TempPath>,
    _echoes: Vec<blazecore_test_support::test_servers::TestServer>,
}

#[path = "h2mux_integration/config.rs"]
mod config;
use config::*;

#[cfg(feature = "optional-peer-tests")]
#[path = "h2mux_integration/inbound.rs"]
mod inbound;
#[cfg(feature = "optional-peer-tests")]
use inbound::*;

#[path = "h2mux_integration/outbound.rs"]
mod outbound;
use outbound::*;

#[path = "h2mux_integration/tcp.rs"]
mod tcp;
#[cfg(feature = "optional-peer-tests")]
pub(super) use tcp::connect_tcp_via_socks5;
use tcp::*;
