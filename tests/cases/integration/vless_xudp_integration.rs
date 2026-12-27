/// Integration tests for VLESS XUDP (UDP-over-TCP) protocol
///
/// Test Architecture:
/// ==================
/// These tests send command-2 VLESS UDP requests to sing-box and verify that its
/// command-3 XUDP outbound interoperates with BlazeCore.
///
/// Test Scenario:
/// ==============
/// Test Client (VLESS UDP)
///   -> sing-box VLESS inbound (non-vision, empty packet_encoding)
///      -> blazecore VLESS+VISION+XUDP Server
///         -> UDP Echo Server (modifies packets)
///
use blazecore_test_support as common;

use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::{
    TestServer, TlsVersion, start_tls_stream_echo_server, start_udp_echo_server,
    start_udp_echo_server_with_suffix,
};
use common::vless::{VlessDestination, VlessUdpClient, parse_uuid};

use std::path::Path;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::sleep;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

// Re-use certificate generation from common test utilities
use common::certs::generate_test_cert_files as generate_test_cert;

async fn connect_vless_udp(
    stream: TcpStream,
    target_addr: &str,
    target_port: u16,
) -> std::io::Result<VlessUdpClient<TcpStream>> {
    VlessUdpClient::connect(
        stream,
        parse_uuid(TEST_UUID)?,
        VlessDestination::Domain(target_addr.to_string(), target_port),
    )
    .await
}

// Bind the wildcard decoy before allocating proxy ports so it cannot steal their reservations.
async fn start_reality_decoy() -> std::io::Result<(TestServer, String)> {
    let (certificate, key, ca) = common::certs::generate_ca_signed_cert_bundle_files("test.local")?;
    let mut certificate_chain = std::fs::read(&certificate)?;
    certificate_chain.extend_from_slice(&std::fs::read(&ca)?);
    std::fs::write(&certificate, certificate_chain)?;

    let server =
        start_tls_stream_echo_server("0.0.0.0", 0, &certificate, &key, TlsVersion::Tls13Only)
            .await?;
    let destination = format!("localhost:{}", server.local_addr().port());
    Ok((server, destination))
}

/// Test UDP through VLESS VISION XUDP with manual VLESS encoding
#[tokio::test]
async fn test_blazecore_vless_vision_xudp_udp_echo() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_vision_xudp_udp_echo().await?;
    let mut client = connect(&proxy, &echo).await?;

    // Send UDP packet through VLESS
    let test_message = b"Hello, UDP XUDP!";
    eprintln!(
        "[TEST] Sending UDP packet: {:?}",
        std::str::from_utf8(test_message)
    );
    client.send_packet(test_message).await?;

    // Read response with proper handling for TCP partial reads
    eprintln!("[TEST] Waiting for UDP echo response...");
    let payload = client.recv_packet(Duration::from_secs(5)).await?;
    eprintln!("[TEST] Decoded payload len: {}", payload.len());
    assert_eq!(payload, [test_message.as_slice(), b" [ECHO]"].concat());

    eprintln!("[TEST] ✓ UDP echo test passed!");
    Ok(())
}

/// Test multiple sequential UDP packets over the same XUDP connection
#[tokio::test]
async fn test_vless_xudp_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_xudp_multiple_packets().await?;
    let client = connect(&proxy, &echo).await?;
    exchange_packets(client, "", 2).await?;

    eprintln!("[TEST] ✓ All 10 packets sent and received successfully!");
    Ok(())
}

/// Test large UDP payloads (1KB, 5KB, 10KB) over XUDP
#[tokio::test]
async fn test_vless_xudp_large_payloads() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_xudp_large_payloads().await?;
    let client = connect(&proxy, &echo).await?;
    verify_payload_sizes(client).await?;

    eprintln!("[TEST] ✓ All large payload tests passed!");
    Ok(())
}

/// Test concurrent XUDP connections
#[tokio::test]
async fn test_vless_xudp_concurrent_connections() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_xudp_multiple_packets().await?;
    concurrent(proxy, echo, 5, false).await?;

    eprintln!("[TEST] ✓ All 5 concurrent connections completed successfully!");
    Ok(())
}

/// Test rapid burst of UDP packets
#[tokio::test]
async fn test_vless_xudp_rapid_burst() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_vless_xudp_multiple_packets().await?;
    let mut client = connect(&proxy, &echo).await?;

    // Send 30 packets rapidly (minimal delay for buffering)
    eprintln!("[TEST] Sending burst of 30 packets...");
    for i in 1..=30 {
        let test_message = format!("Burst-{}", i);
        client.send_packet(test_message.as_bytes()).await?;
        if i % 10 == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    }
    eprintln!("[TEST] All packets sent, waiting for responses...");
    receive_burst(&mut client, 30, 10, 5, "").await?;

    eprintln!("[TEST] ✓ All 30 burst packets sent and received successfully!");
    Ok(())
}

/// Test concurrent VLESS UDP requests to different destinations.
#[tokio::test]
async fn test_vless_xudp_multiple_destinations() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, targets) = start_vless_xudp_multiple_destinations().await?;
    let mut clients = Vec::new();
    for target in targets {
        clients.push(connect(&proxy, &target).await?);
    }

    sleep(Duration::from_millis(100)).await;
    for round in 1..=3 {
        check_round(&mut clients, round).await?;
        sleep(Duration::from_millis(100)).await;
    }

    eprintln!("[TEST] ✓ All 3 destinations communicated correctly");
    Ok(())
}

/// Test VLESS XUDP without VISION flow (plain TLS + XUDP)
/// This verifies that XUDP works independently of VISION
#[tokio::test]
async fn test_vless_non_vision_mux() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_vless_ip, singbox_vless_port), (udp_echo_ip, udp_echo_port)) =
        start_vless_non_vision_mux().await?;
    eprintln!("[TEST] Connecting to sing-box VLESS inbound...");
    let stream = TcpStream::connect(format!("{}:{}", singbox_vless_ip, singbox_vless_port)).await?;
    let mut client = connect_vless_udp(stream, &udp_echo_ip, udp_echo_port).await?;

    // Send test packet
    let test_message = b"Hello, non-VISION XUDP!";
    eprintln!(
        "[TEST] Sending UDP packet: {:?}",
        std::str::from_utf8(test_message)
    );
    client.send_packet(test_message).await?;

    // Read response
    eprintln!("[TEST] Waiting for UDP echo response...");
    let payload = client.recv_packet(Duration::from_secs(5)).await?;
    assert_eq!(payload, [test_message.as_slice(), b" [ECHO]"].concat());
    Ok(())
}

// REALITY + Vision + XUDP Tests
//
// These tests verify that XUDP (UDP-over-TCP multiplexing) works correctly
// with REALITY transport, which is a common production configuration.

/// Generate REALITY x25519 keypair for testing
fn generate_reality_keypair() -> (String, String) {
    use aws_lc_rs::agreement;
    use base64::engine::{Engine as _, general_purpose::URL_SAFE_NO_PAD};
    let private_bytes = random_private_bytes();

    // Create private key from bytes
    let private_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_bytes)
        .expect("Failed to create private key");
    let public_key_bytes = private_key
        .compute_public_key()
        .expect("Failed to compute public key");

    let private_key_b64 = URL_SAFE_NO_PAD.encode(private_bytes);
    let public_key_b64 = URL_SAFE_NO_PAD.encode(public_key_bytes.as_ref());

    (private_key_b64, public_key_b64)
}

/// Test REALITY + Vision + XUDP basic UDP echo
/// Chain: manual VLESS UDP -> sing-box VLESS inbound -> blazecore REALITY+Vision+XUDP server -> UDP echo
#[tokio::test]
async fn test_reality_vision_xudp_udp_echo() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_vless_ip, singbox_vless_port), (udp_echo_ip, udp_echo_port)) =
        start_reality_vision_xudp_udp_echo().await?;
    // Connect and send UDP via VLESS
    eprintln!("[TEST] Connecting to sing-box VLESS inbound...");
    let stream = TcpStream::connect(format!("{}:{}", singbox_vless_ip, singbox_vless_port)).await?;
    let mut client = connect_vless_udp(stream, &udp_echo_ip, udp_echo_port).await?;

    // Send UDP packet
    let test_message = b"Hello, REALITY XUDP!";
    eprintln!(
        "[TEST] Sending UDP packet: {:?}",
        std::str::from_utf8(test_message)
    );
    client.send_packet(test_message).await?;

    // Read response
    eprintln!("[TEST] Waiting for UDP echo response...");
    let payload = client.recv_packet(Duration::from_secs(10)).await?;
    assert_eq!(payload, [test_message.as_slice(), b" [ECHO]"].concat());
    Ok(())
}

/// Test REALITY + Vision + XUDP with multiple sequential packets
#[tokio::test]
async fn test_reality_vision_xudp_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_reality_vision_xudp_multiple_packets().await?;
    let client = connect(&proxy, &echo).await?;
    exchange_packets(client, "REALITY ", 5).await?;

    eprintln!("[TEST] ✓ REALITY + Vision + XUDP multiple packets test passed!");
    Ok(())
}

/// Test REALITY + Vision + XUDP with large UDP payloads (1KB, 3KB, 6KB)
#[tokio::test]
async fn test_reality_vision_xudp_large_payloads() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_reality_vision_xudp_large_payloads().await?;
    let mut client = connect(&proxy, &echo).await?;

    // Test with different payload sizes
    for size in [1024, 3 * 1024, 6 * 1024] {
        let test_message: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();

        eprintln!("[TEST] Sending {} byte payload over REALITY", size);
        client.send_packet(&test_message).await?;
        let response = client.recv_packet(Duration::from_secs(10)).await?;
        assert_eq!(response, test_message);

        sleep(Duration::from_millis(200)).await;
    }

    eprintln!("[TEST] ✓ REALITY + Vision + XUDP large payloads test passed!");
    Ok(())
}

/// Test REALITY + Vision + XUDP rapid burst
#[tokio::test]
async fn test_reality_vision_xudp_rapid_burst() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_reality_vision_xudp_multiple_packets().await?;
    let mut client = connect(&proxy, &echo).await?;

    // Send 20 packets rapidly
    eprintln!("[TEST] Sending burst of 20 packets over REALITY...");
    for i in 1..=20 {
        let test_message = format!("REALITY-Burst-{}", i);
        client.send_packet(test_message.as_bytes()).await?;
        if i % 5 == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    }
    eprintln!("[TEST] All packets sent, waiting for responses...");
    receive_burst(&mut client, 20, 5, 10, "REALITY-").await?;

    eprintln!("[TEST] ✓ REALITY + Vision + XUDP rapid burst test passed!");
    Ok(())
}

/// Test REALITY + Vision + XUDP with multiple sequential connections
/// Each connection establishes a new REALITY handshake, verifying the server
/// can handle multiple connections correctly.
#[tokio::test]
async fn test_reality_vision_xudp_multi_connection() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, echo) = start_reality_vision_xudp_multiple_packets().await?;
    for conn_id in 0..3 {
        let mut client = connect(&proxy, &echo).await?;
        for i in 1..=3 {
            let test_message = format!("REALITY-Conn-{}-Packet-{}", conn_id, i);
            client.send_packet(test_message.as_bytes()).await?;
            let payload = client.recv_packet(Duration::from_secs(10)).await?;
            assert_eq!(payload, [test_message.as_bytes(), b" [ECHO]"].concat());
        }

        eprintln!("[TEST-{}] ✓ Completed successfully", conn_id);

        // Small delay between connections
        sleep(Duration::from_millis(100)).await;
    }

    eprintln!("[TEST] ✓ REALITY + Vision + XUDP multi-connection test passed!");
    Ok(())
}

/// Test REALITY + Vision + XUDP with concurrent connections
/// This test verifies the blazecore server can handle concurrent REALITY connections correctly.
#[tokio::test]
async fn test_reality_vision_xudp_concurrent_connections() -> Result<(), Box<dyn std::error::Error>>
{
    let (_servers, proxy, echo) = start_reality_vision_xudp_multiple_packets().await?;
    concurrent(proxy, echo, 3, true).await?;

    eprintln!("[TEST] ✓ REALITY + Vision + XUDP concurrent connections test passed!");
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

#[path = "vless_xudp_integration/config.rs"]
mod config;
use config::*;

#[path = "vless_xudp_integration/fixtures.rs"]
mod fixtures;
use fixtures::*;

type Client = VlessUdpClient<TcpStream>;
async fn connect(proxy: &RelayAddress, echo: &RelayAddress) -> std::io::Result<Client> {
    let stream = TcpStream::connect(format!("{}:{}", proxy.0, proxy.1)).await?;
    connect_vless_udp(stream, &echo.0, echo.1).await
}

fn random_private_bytes() -> [u8; 32] {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};

    let rng = SystemRandom::new();

    // Generate raw private key bytes
    let mut private_bytes = [0u8; 32];
    rng.fill(&mut private_bytes)
        .expect("Failed to generate random bytes");
    private_bytes
}

#[path = "vless_xudp_integration/traffic.rs"]
mod traffic;
use traffic::*;
