/// Integration tests for Snell protocol
///
/// Test Architecture:
/// ==================
/// Snell is similar to Shadowsocks but uses Argon2id for key derivation and
/// has a different protocol format.
///
/// Test Scenarios:
/// ===============
/// 1. blazecore as Snell Server (with blazecore HTTP client) - TCP tests
/// 2. blazecore as Snell Client (connecting to blazecore Snell server) - TCP tests
/// 3. UDP tests via SOCKS5 UDP ASSOCIATE -> Snell chain
///
/// Note: sing-box does not support Snell as an outbound type, so we test
/// blazecore-to-blazecore interoperability.
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{ProxyTestFixture, ShadowsocksCipher, start_blazecore_server};
use common::test_servers::start_udp_echo_server;
use std::net::SocketAddr;

const TEST_PASSWORD: &str = "test-snell-password-1234";

// Snell Server Tests (blazecore as server, blazecore as client)

#[tokio::test]
async fn test_snell_server_aes256gcm() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> blazecore HTTP proxy (with Snell client) -> blazecore Snell server -> internet
    ProxyTestFixture::new()
        .with_blazecore_snell_client(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .with_blazecore_snell_server(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .test_local_http_hostname(1024)
        .await
}

#[tokio::test]
async fn test_snell_server_aes128gcm() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_snell_client(ShadowsocksCipher::Aes128Gcm, TEST_PASSWORD)
        .with_blazecore_snell_server(ShadowsocksCipher::Aes128Gcm, TEST_PASSWORD)
        .test_local_http(1024)
        .await
}

#[tokio::test]
async fn test_snell_server_chacha20() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_snell_client(ShadowsocksCipher::ChaCha20IetfPoly1305, TEST_PASSWORD)
        .with_blazecore_snell_server(ShadowsocksCipher::ChaCha20IetfPoly1305, TEST_PASSWORD)
        .test_local_http(1024)
        .await
}

// HTTPS Tests (verify TLS passthrough works)

#[tokio::test]
async fn test_snell_https_aes256gcm() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_snell_client(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .with_blazecore_snell_server(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .test_local_https_tls13(1024)
        .await
}

#[tokio::test]
async fn test_snell_multiple_requests() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_snell_client(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .with_blazecore_snell_server(ShadowsocksCipher::Aes256Gcm, TEST_PASSWORD)
        .with_local_http_server()
        .build()
        .await?;
    check_requests(fixture).await
}

async fn check_requests(
    fixture: blazecore_test_support::test_fixture::BuiltFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    // Make multiple requests to test connection reuse
    for i in 0..5 {
        let size = 100 * (i + 1);
        let body = fixture
            .test_local_server(&format!("/bytes/{}", size), false)
            .await?;
        assert_eq!(
            body.len(),
            size,
            "Request {} should return {} bytes",
            i,
            size
        );
    }

    Ok(())
}

// UDP Tests (SOCKS5 UDP ASSOCIATE -> Snell chain -> UDP echo server)

/// Test basic UDP through Snell chain
#[tokio::test]
async fn test_snell_udp_basic() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), (echo_ip, echo_port)) =
        start_snell_udp_basic().await?;
    // Perform UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;

    // Send test message
    let test_message = b"Hello via Snell UDP!";
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;
    let response = association.send_to(target, test_message).await?;
    assert_snell_echo(response)
}

fn assert_snell_echo(response: Vec<u8>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let response_str = String::from_utf8_lossy(&response);
    eprintln!("[TEST] Received response: {}", response_str);
    assert!(
        response_str.starts_with("Hello via Snell UDP!"),
        "Response should start with original message"
    );
    assert!(
        response_str.ends_with(" [ECHO]"),
        "Response should contain echo marker"
    );

    Ok(())
}

/// Test multiple UDP packets through Snell
#[tokio::test]
async fn test_snell_udp_multiple_packets() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), (echo_ip, echo_port)) =
        start_snell_udp_basic().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;
    check_packets(association, target).await
}

async fn check_packets(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    target: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Send multiple packets
    for i in 0..20 {
        let msg = format!("Packet number {}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;

        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.starts_with(&msg),
            "Packet {i}: expected '{msg}', got '{response_str}'"
        );
    }

    eprintln!("[TEST] Successfully sent and received 20 UDP packets through Snell");
    Ok(())
}

/// Test UDP through Snell with ChaCha20 cipher
#[tokio::test]
async fn test_snell_udp_chacha20() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), (echo_ip, echo_port)) =
        start_snell_udp_chacha20().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;

    let test_message = b"ChaCha20 Snell UDP test";
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;
    let response = association.send_to(target, test_message).await?;

    let response_str = String::from_utf8_lossy(&response);
    assert!(
        response_str.starts_with("ChaCha20 Snell UDP test"),
        "Response should contain original message"
    );

    eprintln!("[TEST] ChaCha20 Snell UDP test passed");
    Ok(())
}

/// Test UDP with various packet sizes through Snell
#[tokio::test]
async fn test_snell_udp_various_sizes() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), (echo_ip, echo_port)) =
        start_snell_udp_basic().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;

    // Test various sizes
    let sizes = [1, 10, 100, 500, 1000, 2000, 4000, 8000];
    for &size in &sizes {
        let payload: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        let response = association.send_to(target, &payload).await?;

        check_size(size, &response, &payload);
        eprintln!("[TEST] Size {} passed", size);
    }

    eprintln!("[TEST] All size tests passed");
    Ok(())
}

/// Test UDP through Snell with multiple concurrent destinations
/// This verifies the UDP router correctly demultiplexes packets to different destinations
#[tokio::test]
async fn test_snell_udp_multi_destination() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let (
        _servers,
        (socks5_ip, socks5_port),
        [
            (echo1_ip, echo1_port),
            (echo2_ip, echo2_port),
            (echo3_ip, echo3_port),
        ],
    ) = start_snell_udp_multi_destination().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;
    let target1: SocketAddr = format!("{echo1_ip}:{echo1_port}").parse()?;
    let target2: SocketAddr = format!("{echo2_ip}:{echo2_port}").parse()?;
    let target3: SocketAddr = format!("{echo3_ip}:{echo3_port}").parse()?;
    check_rounds(association, [target1, target2, target3]).await?;

    eprintln!(
        "[TEST] Multi-destination test passed - 15 total packets to 3 different destinations"
    );
    Ok(())
}

/// Test UDP through Snell with rapid alternation between destinations
/// This stress-tests the session management
#[tokio::test]
async fn test_snell_udp_rapid_destination_switching()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), (echo1_ip, echo1_port), (echo2_ip, echo2_port)) =
        start_snell_udp_rapid_destination_switching().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;
    let target1: SocketAddr = format!("{echo1_ip}:{echo1_port}").parse()?;
    let target2: SocketAddr = format!("{echo2_ip}:{echo2_port}").parse()?;
    alternate_destinations(association, target1, target2).await?;

    eprintln!("[TEST] Rapid switching test passed - 50 packets alternating between 2 destinations");
    Ok(())
}

async fn alternate_destinations(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    target1: std::net::SocketAddr,
    target2: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Rapidly alternate between destinations
    for i in 0..50 {
        let (target, label) = if i % 2 == 0 {
            (target1, "A")
        } else {
            (target2, "B")
        };

        let msg = format!("Packet {} to {}", i, label);
        let response = association.send_to(target, msg.as_bytes()).await?;

        let resp_str = String::from_utf8_lossy(&response);
        assert!(
            resp_str.starts_with(&msg),
            "Packet {i}: expected '{msg}', got '{resp_str}'"
        );
    }
    Ok(())
}

/// Test UDP through Snell with hostname-based destination
/// This tests the ATYP=3 (domain name) path through the protocol
#[tokio::test]
async fn test_snell_udp_hostname_destination()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks5_ip, socks5_port), echo_port) =
        start_snell_udp_hostname_destination().await?;
    let association = Socks5UdpAssociation::connect(&socks5_ip, socks5_port).await?;
    check_hostname(association, echo_port).await
}

async fn check_hostname(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    echo_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Test with hostname "localhost" instead of IP address
    // This exercises the hostname encoding path in Snell UDP
    for i in 0..5 {
        let msg = format!("Hostname test packet {}", i);
        let response = association
            .send_to_hostname("localhost", echo_port, msg.as_bytes())
            .await?;

        let resp_str = String::from_utf8_lossy(&response);
        assert!(
            resp_str.starts_with(&msg),
            "Packet {i}: expected '{msg}', got '{resp_str}'"
        );
        eprintln!("[TEST] Hostname packet {} OK", i);
    }

    eprintln!("[TEST] Hostname destination test passed");
    Ok(())
}

type RelayAddress = (String, u16);
struct Servers {
    _proxies: Vec<(
        blazecore_test_support::process::ProcessGuard,
        tempfile::NamedTempFile,
    )>,
    _echoes: Vec<blazecore_test_support::test_servers::TestServer>,
}

async fn start_snell_udp_basic() -> common::SendTestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut ports = PortHelper::new();
    let socks5_addr = ports.get_listener_port();
    let snell_addr = ports.get_listener_port();
    let echo_addr = ports.get_port();
    let echo_server = start_udp_echo_server(&echo_addr.0, echo_addr.1).await?;
    let config = snell_udp_settings(&socks5_addr, &snell_addr);
    let blazecore = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, socks5_addr, echo_addr))
}

async fn start_snell_udp_chacha20() -> common::SendTestResult<(Servers, RelayAddress, RelayAddress)>
{
    let mut ports = PortHelper::new();
    let socks5_addr = ports.get_listener_port();
    let snell_addr = ports.get_listener_port();
    let echo_addr = ports.get_port();
    let echo_server = start_udp_echo_server(&echo_addr.0, echo_addr.1).await?;
    let config = snell_udp_chacha20_settings(&socks5_addr, &snell_addr);
    let blazecore = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, socks5_addr, echo_addr))
}

async fn start_snell_udp_multi_destination() -> common::SendTestResult<RelayBatch> {
    let mut ports = PortHelper::new();
    let socks5_addr = ports.get_listener_port();
    let snell_addr = ports.get_listener_port();
    let echo1 = ports.get_port();
    let echo2 = ports.get_port();
    let echo3 = ports.get_port();
    let echo_server1 = start_udp_echo_server(&echo1.0, echo1.1).await?;
    let echo_server2 = start_udp_echo_server(&echo2.0, echo2.1).await?;
    let echo_server3 = start_udp_echo_server(&echo3.0, echo3.1).await?;
    let config = snell_udp_settings(&socks5_addr, &snell_addr);
    let blazecore = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server3, echo_server2, echo_server1],
    };
    Ok((servers, socks5_addr, [echo1, echo2, echo3]))
}

async fn start_snell_udp_rapid_destination_switching()
-> common::SendTestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut ports = PortHelper::new();
    let socks5_addr = ports.get_listener_port();
    let snell_addr = ports.get_listener_port();
    let echo1 = ports.get_port();
    let echo2 = ports.get_port();
    let echo_server1 = start_udp_echo_server(&echo1.0, echo1.1).await?;
    let echo_server2 = start_udp_echo_server(&echo2.0, echo2.1).await?;
    let config = snell_udp_settings(&socks5_addr, &snell_addr);
    let blazecore = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server2, echo_server1],
    };
    Ok((servers, socks5_addr, echo1, echo2))
}

async fn start_snell_udp_hostname_destination()
-> common::SendTestResult<(Servers, RelayAddress, u16)> {
    let mut ports = PortHelper::new();
    let socks5_addr = ports.get_listener_port();
    let snell_addr = ports.get_listener_port();
    let (_echo_ip, echo_port) = ports.get_port();
    let echo_server4 = start_udp_echo_server("127.0.0.1", echo_port).await?;
    let echo_server6 = start_udp_echo_server("::1", echo_port).await?;
    let config = snell_udp_settings(&socks5_addr, &snell_addr);
    let blazecore = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server6, echo_server4],
    };
    Ok((servers, socks5_addr, echo_port))
}

#[path = "snell_integration/config.rs"]
mod config;
use config::*;

fn check_size(size: usize, response: &[u8], payload: &[u8]) {
    // Response includes echo marker, so it's longer than original
    assert!(
        response.len() >= size,
        "Size {}: response {} bytes, expected at least {}",
        size,
        response.len(),
        size
    );
    // Verify payload prefix matches
    assert_eq!(
        &response[..size],
        payload,
        "Size {}: payload mismatch",
        size
    );
}

async fn check_rounds(
    association: Socks5UdpAssociation,
    targets: [SocketAddr; 3],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for round in 0..5 {
        for (idx, target) in targets.iter().enumerate() {
            let server = idx + 1;
            let msg = format!("Echo{server} round {round}");
            let response = association.send_to(*target, msg.as_bytes()).await?;
            let reply = String::from_utf8_lossy(&response);
            assert!(
                reply.starts_with(&msg),
                "Round {round} Echo{server}: expected {msg}, got {reply}"
            );
        }
        eprintln!("[TEST] Round {round} completed for all 3 destinations");
    }
    Ok(())
}

type RelayBatch = (Servers, RelayAddress, [RelayAddress; 3]);
