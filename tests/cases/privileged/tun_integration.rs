//! TUN device integration tests.
//!
//! These tests verify that the TUN device and our smoltcp-based TCP/IP stack work correctly.
//! Some tests require root privileges to create TUN devices on Linux.
//! Run with: `cargo test --features privileged-tests --test privileged tun:: -- --test-threads=1`.
//! Device creation and the long idle test are ignored and must be selected explicitly.

use blazecore_test_support as common;

use std::time::Duration;

use tun::AbstractDevice;

// Unit Tests (no root required)

/// Test our UDP handler can build and parse packets correctly.
#[test]
fn test_udp_packet_roundtrip() {
    packets::udp_packet_roundtrip()
}

// Root-Required Tests - TUN Device Creation

/// Test that we can create a TUN device.
///
/// This test requires root privileges on Linux.
/// Run with: `sudo cargo test test_tun_device_creation -- --ignored`
#[tokio::test]
#[ignore]
async fn test_tun_device_creation() {
    let config = tun_device();

    // Create the TUN device
    let device = tun::create_as_async(&config).expect("Failed to create TUN device");

    // Verify device properties
    let mtu = device.mtu().expect("Failed to get MTU");
    assert_eq!(mtu, 1500);

    let name = device.tun_name().expect("Failed to get name");
    assert!(name.starts_with("blazecore_test"));

    println!("TUN device created: {} with MTU {}", name, mtu);
}

fn tun_device() -> tun::Configuration {
    // Create TUN device configuration
    let mut config = tun::Configuration::default();
    config
        .tun_name("blazecore_test0")
        .address((10, 200, 200, 1))
        .netmask((255, 255, 255, 0))
        .destination((10, 200, 200, 1))
        .mtu(1500)
        .up();

    #[cfg(target_os = "linux")]
    config.platform_config(|p| {
        p.ensure_root_privileges(true);
    });
    config
}

// Root-Required Tests - Using ProxyTestFixture

use common::test_fixture::ProxyTestFixture;

/// End-to-end test: curl through TUN interface to local HTTP server using fixture.
///
/// This test uses the ProxyTestFixture pattern for clean setup/teardown.
/// Traffic flows: curl -> TUN -> our smoltcp stack -> local HTTP server
///
/// Requires root privileges on Linux.
/// Run with: `cargo test test_tun_fixture_http -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_http() -> Result<(), Box<dyn std::error::Error>> {
    http::http().await
}

/// Test verified data transfer through TUN using curl (10MB).
///
/// This uses curl to fetch the verified endpoint, letting us compare with direct TCP.
/// Run with: `cargo test test_tun_fixture_verified_curl -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_verified_curl() -> Result<(), Box<dyn std::error::Error>> {
    http::verified_curl().await
}

/// Test verified data transfer through TUN (smaller size for quick test).
///
/// Requires root privileges on Linux.
/// Run with: `cargo test test_tun_fixture_verified -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_verified() -> Result<(), Box<dyn std::error::Error>> {
    http::verified().await
}

/// Test 500MB streaming transfer through TUN using curl.
/// Run with: `cargo test test_tun_fixture_streaming_500mb -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_streaming_500mb() -> Result<(), Box<dyn std::error::Error>> {
    http::streaming_500mb().await
}

/// Test 1GB single streaming transfer through TUN using curl.
/// Run with: `cargo test test_tun_fixture_streaming_1gb_single -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_streaming_1gb_single() -> Result<(), Box<dyn std::error::Error>> {
    http::streaming_1gb_single().await
}

/// Test 500MB verified transfer through TUN (uses Tokio TCP directly, not curl).
/// Covers direct Tokio TCP transfer independently of curl.
/// Run with: `cargo test test_tun_fixture_verified_500mb -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_verified_500mb() -> Result<(), Box<dyn std::error::Error>> {
    http::verified_500mb().await
}

/// Test streaming transfer through TUN (smaller size for quick test).
///
/// Requires root privileges on Linux.
/// Run with: `cargo test test_tun_fixture_streaming -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_streaming() -> Result<(), Box<dyn std::error::Error>> {
    http::streaming().await
}

/// 2GB streaming test via TUN + our smoltcp stack (using 20x100MB connections).
///
/// Run with: `cargo test test_tun_fixture_streaming_2gb -- --nocapture`
#[tokio::test]
async fn test_tun_fixture_streaming_2gb() -> Result<(), Box<dyn std::error::Error>> {
    http::streaming_2gb().await
}

/// Test that idle TCP connections remain usable after six minutes.
///
/// Run with: `cargo test test_tun_tcp_idle_connection -- --nocapture --ignored`
#[tokio::test]
#[ignore] // Takes 6+ minutes to run
async fn test_tun_tcp_idle_connection() -> Result<(), Box<dyn std::error::Error>> {
    tcp::idle().await
}

/// Test graceful shutdown with pending data in send queue.
///
/// Verifies that socket.close() waits for send_queue() to drain before sending FIN.
///
/// Run with: `cargo test test_tun_tcp_graceful_shutdown -- --nocapture`
#[tokio::test]
async fn test_tun_tcp_graceful_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    tcp::graceful().await
}

/// Test half-close (shutdown write while still reading).
///
/// Verifies proper FIN-ACK handling when one side closes while data flows the other way.
///
/// Run with: `cargo test test_tun_tcp_half_close -- --nocapture`
#[tokio::test]
async fn test_tun_tcp_half_close() -> Result<(), Box<dyn std::error::Error>> {
    tcp::half_close().await
}

// Root-Required Tests - TUN UDP Integration

use common::port_helper::PortHelper;
use common::test_fixture::{
    add_route_via_device, start_blazecore_server, start_blazecore_server_with_sudo,
};
use common::test_servers::{start_udp_echo_server_with_suffix, start_udp_response_server};
use std::path::Path;
use std::process::Command;
use tokio::net::UdpSocket;

/// End-to-end test: UDP through TUN -> VLESS UDP-over-TCP -> UDP echo server.
///
/// This test verifies the complete UDP flow through TUN:
/// 1. UDP packet enters TUN device
/// 2. Our smoltcp-based stack extracts UDP payload
/// 3. TunUdpStream + UdpRouter routes through VLESS proxy
/// 4. VLESS UDP-over-TCP carries packet to destination
/// 5. Response comes back through the same path
///
/// Traffic flow:
/// ```text
/// UDP Client (tokio UdpSocket)
///   -> TUN device (blazecore_udp)
///      -> our smoltcp stack (UDP handler)
///         -> blazecore TUN server with UdpRouter
///            -> blazecore VLESS server (UDP-over-TCP)
///               -> UDP Echo Server
///               <- Echo response
///            <- VLESS UDP response
///         <- UdpRouter writes back
///      <- our stack builds IP packet
///   <- TUN device
/// <- UDP Client receives response
/// ```
///
/// Requires root privileges on Linux.
/// Run with: `cargo test test_tun_udp_vless_echo -- --nocapture`
#[tokio::test]
async fn test_tun_udp_vless_echo() -> Result<(), Box<dyn std::error::Error>> {
    udp::vless_echo().await
}

// Root-Required Tests - IPv6 TCP

/// Test IPv6 UDP packet building and parsing roundtrip.
#[test]
fn test_udp_ipv6_packet_roundtrip() {
    packets::udp_ipv6_packet_roundtrip()
}

/// Test TCP IPv6 packet parsing.
#[test]
fn test_tcp_ipv6_packet_parsing() {
    packets::tcp_ipv6_packet_parsing()
}

// Root-Required Tests - ICMP/Ping

/// Test ICMP Echo Request (ping) packet parsing.
#[test]
fn test_icmp_echo_request_parsing() {
    packets::icmp_echo_request_parsing()
}

/// Test ICMPv6 Echo Request (ping6) packet parsing.
#[test]
fn test_icmpv6_echo_request_parsing() {
    packets::icmpv6_echo_request_parsing()
}

/// Test packet filtering rejects broadcast addresses.
#[test]
fn test_packet_filtering_broadcast() {
    packets::packet_filtering_broadcast()
}

/// Test packet filtering rejects multicast addresses.
#[test]
fn test_packet_filtering_multicast() {
    packets::packet_filtering_multicast()
}

/// Test ICMP ping through TUN interface using smoltcp's automatic reply.
///
/// This test verifies that smoltcp correctly responds to ICMP Echo Requests.
/// Run with: `cargo test test_tun_icmp_ping -- --nocapture`
#[tokio::test]
async fn test_tun_icmp_ping() -> Result<(), Box<dyn std::error::Error>> {
    let tun_name = "blazecore_ping";
    let tun_ip = "10.200.251.1";
    let ping_target = "10.200.251.2";
    let _server = start_ping_server(tun_name, tun_ip).await?;

    // Add route for ping target through TUN
    let destination = format!("{ping_target}/32");
    let _route_guard = add_route_via_device(&destination, tun_name)?;

    tokio::time::sleep(Duration::from_millis(200)).await;
    let output = run_ping(ping_target, tun_name)?;
    assert_ping(output);

    Ok(())
}

async fn start_ping_server(
    tun_name: &str,
    tun_ip: &str,
) -> std::io::Result<(common::process::ProcessGuard, tempfile::NamedTempFile)> {
    // Will be handled by smoltcp

    // Start blazecore TUN server with minimal config
    let tun_config = format!(
        include_str!("tun_integration/tun_icmp_ping_tun.json.in"),
        tun_name, tun_ip
    );

    // Start TUN server with sudo (requires root for TUN device creation)
    let (_guard, _config_file) = start_blazecore_server_with_sudo(&tun_config)?;

    // Wait for TUN to be ready
    tokio::time::sleep(Duration::from_millis(1000)).await;
    Ok((_guard, _config_file))
}

fn run_ping(ping_target: &str, tun_name: &str) -> std::io::Result<std::process::Output> {
    // Run ping with short timeout
    eprintln!("[TEST] Pinging {} through TUN {}...", ping_target, tun_name);
    let output = Command::new("sudo")
        .args(["-n", "ping", "-c", "3", "-W", "2", ping_target])
        .output()?;
    Ok(output)
}

fn assert_ping(output: std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    eprintln!("[TEST] Ping output:\n{}", stdout);
    if !stderr.is_empty() {
        eprintln!("[TEST] Ping stderr:\n{}", stderr);
    }

    assert!(
        output.status.success(),
        "ICMP ping through TUN failed: {stderr}"
    );
}

// =============================================================================
// TUN UDP Session Management Tests
// =============================================================================
//
// These tests validate the session-based UDP manager which keys sessions by
// local (app) address rather than destination. This ensures:
// - Multiple apps sending to the same destination get their responses correctly
// - One app sending to multiple destinations works properly
// - Session cleanup and LRU eviction work correctly

/// Test that multiple local addresses (simulating multiple apps) can send UDP
/// through TUN and each receives their own responses correctly.
///
/// Verifies that multiple apps sending to the same destination retain independent
/// response routing.
///
/// Run with: `cargo test test_tun_udp_multi_local_address -- --nocapture`
#[tokio::test]
async fn test_tun_udp_multi_local_address() -> Result<(), Box<dyn std::error::Error>> {
    udp::multi_local().await
}

/// Test that one local address can send to multiple destinations and receive
/// all responses correctly.
///
/// Run with: `cargo test test_tun_udp_multi_destination -- --nocapture`
#[tokio::test]
async fn test_tun_udp_multi_destination() -> Result<(), Box<dyn std::error::Error>> {
    udp::multi_target().await
}

/// Stress test: rapid multi-flow UDP through TUN.
///
/// This test creates many simultaneous UDP flows to stress the session manager.
///
/// Run with: `cargo test test_tun_udp_stress -- --nocapture`
#[tokio::test]
async fn test_tun_udp_stress() -> Result<(), Box<dyn std::error::Error>> {
    udp::stress().await
}

#[path = "tun_integration/packets.rs"]
mod packets;

async fn http_fixture() -> Result<common::test_fixture::BuiltFixture, Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_tun_entry()
        .with_local_http_server()
        .build()
        .await
}

#[path = "tun_integration/tcp.rs"]
mod tcp;

#[path = "tun_integration/udp.rs"]
mod udp;

#[path = "tun_integration/http.rs"]
mod http;
