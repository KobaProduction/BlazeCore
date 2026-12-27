/// Integration tests for SOCKS5 UDP ASSOCIATE (RFC 1928)
///
/// Test Architecture:
/// ==================
/// These tests verify that blazecore correctly implements native SOCKS5 UDP ASSOCIATE.
/// Unlike UoT tests which tunnel UDP over TCP, UDP ASSOCIATE uses a real UDP socket.
///
/// Key Protocol Points:
/// 1. Client establishes TCP connection and sends CMD=0x03 (UDP ASSOCIATE)
/// 2. Server binds UDP socket and returns BND.ADDR:BND.PORT in response
/// 3. Client sends/receives UDP packets through the relay
/// 4. UDP relay terminates when TCP connection closes
///
/// Test Categories:
/// ================
/// 1. Basic functionality - single packet, response verification
/// 2. Multiple packets - many packets through same association
/// 3. Multi-destination - packets to different targets through same relay
/// 4. TCP close behavior - verify UDP relay terminates correctly
/// 5. Multiple associations - multiple concurrent UDP relays
/// 6. Error handling - disabled UDP, auth failures
/// 7. Edge cases - various packet sizes, domain addresses
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::{
    Socks5UdpAssociation, SocksDestination, decode_udp_datagram, encode_udp_datagram,
    send_udp_datagram,
};
use common::test_fixture::start_blazecore_server;
use common::test_servers::{start_udp_echo_server, start_udp_echo_server_with_suffix};

use std::collections::HashSet;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

// BASIC FUNCTIONALITY TESTS

#[tokio::test]
async fn udp_associate_accepts_private_and_cross_family_hints()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ports = PortHelper::new();
    let (ip, port) = ports.get_listener_port();
    let (echo_ip, echo_port) = ports.get_port();
    let _echo = start_udp_echo_server(&echo_ip, echo_port).await?;
    let (_server, _config) = start_blazecore_server(&format!(
        include_str!(
            "socks5_udp_associate_test/udp_associate_accepts_private_and_cross_family_hints.json.in"
        ),
        ip = ip,
        port = port
    ))?;
    ports.wait_for_all_ports().await?;
    let target: std::net::SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;
    for hint in ["[::1]:0", "10.0.0.1:0", "[fd00::1]:0", "127.0.0.2:0"] {
        check_hint(&ip, port, hint, target).await?;
    }
    Ok(())
}

/// Test basic UDP ASSOCIATE - single packet echo
#[tokio::test]
async fn test_udp_associate_basic() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"Hello UDP!").await?;
    eprintln!(
        "[TEST] Got response, length: {}, bytes: {:02x?}",
        response.len(),
        &response[..std::cmp::min(50, response.len())]
    );
    eprintln!("[TEST] Response: {}", String::from_utf8_lossy(&response));
    assert_eq!(response, b"Hello UDP! [ECHO]");

    eprintln!("[TEST] Basic UDP ASSOCIATE test PASSED");
    Ok(())
}

/// Test UDP ASSOCIATE with authentication
#[tokio::test]
async fn test_udp_associate_with_auth() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_with_auth().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect_with_password(
        &blazecore_ip,
        blazecore_port,
        "testuser",
        "testpass123",
    )
    .await?;
    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"Auth test!").await?;
    assert_eq!(response, b"Auth test! [ECHO]");

    eprintln!("[TEST] UDP ASSOCIATE with auth test PASSED");
    Ok(())
}

// MULTIPLE PACKETS TESTS

/// Test many packets through same UDP association
#[tokio::test]
async fn test_udp_associate_many_packets() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send 50 packets
    for i in 0..50 {
        let msg = format!("Packet-{:04}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert_eq!(response, [msg.as_bytes(), b" [ECHO]"].concat());

        if i % 10 == 0 {
            eprintln!("[TEST] Packet {} OK", i);
        }
    }

    eprintln!("[TEST] Many packets test PASSED (50 packets)");
    Ok(())
}

/// Test rapid-fire packets (stress test)
#[tokio::test]
async fn test_udp_associate_rapid_fire() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = SocksDestination::Ip(format!("{udp_echo_ip}:{udp_echo_port}").parse()?);

    // Send packets as fast as possible, then collect responses
    let mut pending: HashSet<Vec<u8>> = (0..20)
        .map(|i| format!("RAPID-{i:04} [ECHO]").into_bytes())
        .collect();
    send_rapid(&association, &target, &mut pending).await?;
    assert!(pending.is_empty());

    eprintln!("[TEST] Rapid-fire test PASSED");
    Ok(())
}

// MULTI-DESTINATION TESTS

/// Test sending to multiple destinations through same relay
#[tokio::test]
async fn test_udp_associate_multi_destination()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (ip, port), [one, two, three]) = start_multi_destination().await?;
    sleep(Duration::from_millis(200)).await;
    let association = Socks5UdpAssociation::connect(&ip, port).await?;
    let targets = [
        (address(one)?, ("Server1", b" [SERVER-1]".as_slice())),
        (address(two)?, ("Server2", b" [SERVER-2]".as_slice())),
        (address(three)?, ("Server3", b" [SERVER-3]".as_slice())),
    ];
    check_endpoints(association, targets).await
}

// TCP CLOSE BEHAVIOR TESTS (CRITICAL)

/// Test that UDP relay terminates when TCP connection closes
#[tokio::test]
async fn test_udp_associate_tcp_close_terminates_relay()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = SocksDestination::Ip(format!("{udp_echo_ip}:{udp_echo_port}").parse()?);

    // Verify UDP works before TCP close
    let response = association
        .send_to_with_timeout(target.clone(), b"Before close", Duration::from_secs(5))
        .await?;
    assert_eq!(response, b"Before close [ECHO]");
    eprintln!("[TEST] UDP works before TCP close");
    let error = close_then_send(association, target).await;
    assert_relay_closed(error);

    eprintln!("[TEST] TCP close terminates relay test PASSED");
    Ok(())
}

/// Test that we can create a new association after closing the previous one
#[tokio::test]
async fn test_udp_associate_reestablish_after_close()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
    single_exchange(&blazecore_ip, blazecore_port, target, b"First").await?;

    sleep(Duration::from_millis(300)).await;
    single_exchange(&blazecore_ip, blazecore_port, target, b"Second").await?;

    eprintln!("[TEST] Re-establish after close test PASSED");
    Ok(())
}

// MULTIPLE CONCURRENT ASSOCIATIONS TESTS

/// Test multiple concurrent UDP associations
#[tokio::test]
async fn test_udp_associate_multiple_concurrent()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (ip, port), echo) = start_basic().await?;
    sleep(Duration::from_millis(200)).await;
    let target = address(echo)?;
    let mut associations = open_connections(ip, port, 5).await?;
    check_connections(&associations, target, "Association").await?;

    // Close some associations and verify others still work
    drop(associations.remove(0));
    drop(associations.remove(0));
    sleep(Duration::from_millis(200)).await;
    check_connections(&associations, target, "StillAlive").await?;

    eprintln!("[TEST] Remaining associations still work after others closed");
    eprintln!("[TEST] Multiple concurrent associations test PASSED");
    Ok(())
}

// ERROR HANDLING TESTS

/// Test that UDP ASSOCIATE is rejected when udp_enabled is false
#[tokio::test]
async fn test_udp_associate_disabled() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port)) = start_disabled().await?;
    // UDP ASSOCIATE should fail with command not supported (0x07)
    let error = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(
        error.to_string().contains("code 0x07"),
        "unexpected UDP ASSOCIATE rejection: {error}"
    );

    eprintln!("[TEST] UDP ASSOCIATE disabled test PASSED");
    Ok(())
}

/// Test wrong authentication fails
#[tokio::test]
async fn test_udp_associate_wrong_auth() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port)) = start_wrong_auth().await?;
    let mut control = TcpStream::connect((blazecore_ip.as_str(), blazecore_port)).await?;
    control.write_all(&[5, 1, 2]).await?;

    let mut greeting = [0; 2];
    timeout(Duration::from_secs(5), control.read_exact(&mut greeting)).await??;
    assert_eq!(greeting, [5, 2]);
    send_wrong_auth(&mut control).await?;
    assert_auth_rejected(&mut control).await?;
    retry_correct_password(blazecore_ip, blazecore_port).await?;

    eprintln!("[TEST] Wrong authentication test PASSED");
    Ok(())
}

// EDGE CASE TESTS

/// Test various UDP packet sizes
#[tokio::test]
async fn test_udp_associate_various_sizes() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_basic().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Test various sizes from tiny to large
    let sizes = [1, 10, 100, 500, 1000, 2000, 4000, 8000, 16000, 32000];

    for &size in &sizes {
        let payload: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        let response = association.send_to(target, &payload).await?;

        assert_eq!(response, [payload.as_slice(), b" [ECHO]"].concat());
        eprintln!("[TEST] {} bytes OK", size);
    }

    eprintln!("[TEST] Various sizes test PASSED");
    Ok(())
}

// MIXED PROTOCOL TESTS

/// Test UDP ASSOCIATE through mixed HTTP+SOCKS5 server
#[tokio::test]
async fn test_mixed_server_udp_associate() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (blazecore_ip, blazecore_port), (udp_echo_ip, udp_echo_port)) =
        start_mixed_server_udp_associate().await?;
    sleep(Duration::from_millis(200)).await;

    // SOCKS5 through mixed server should work
    let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
    let target = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"Mixed server!").await?;
    assert_eq!(response, b"Mixed server! [ECHO]");

    eprintln!("[TEST] Mixed server UDP ASSOCIATE test PASSED");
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

#[path = "socks5_udp_associate_test/config.rs"]
mod config;
use config::*;

#[path = "socks5_udp_associate_test/fixtures.rs"]
mod fixtures;
use fixtures::*;

type ExpectedReply = (&'static str, &'static [u8]);
type Endpoint = (std::net::SocketAddr, ExpectedReply);

type Connections = Vec<(Socks5UdpAssociation, usize)>;

#[path = "socks5_udp_associate_test/exchange.rs"]
mod exchange;
use exchange::*;
