/// Integration tests for SOCKS UDP-over-TCP (UoT) protocol
///
/// Test Architecture:
/// ==================
/// UoT allows UDP traffic to be tunneled over a SOCKS TCP connection
/// by using magic addresses:
/// - V1: `sp.udp-over-tcp.arpa` - each packet has full address
/// - V2: `sp.v2.udp-over-tcp.arpa` - optional connect mode for single destination
///
/// Test Scenario:
/// ==============
/// sing-box SOCKS client (with UoT enabled via direct outbound)
///   -> blazecore SOCKS Server with UoT
///      -> UDP Echo Server (local)
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::sleep;

// SOCKS UoT V1 TESTS

/// Test SOCKS UoT V1 - basic functionality
/// Architecture: singbox(socks client + socks outbound w/ uot_v1) -> blazecore(socks server) -> udp echo
#[tokio::test]
async fn test_socks_uot_v1_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_socks_uot_v1_basic().await?;
    sleep(Duration::from_millis(300)).await;

    // Use SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send test packet
    let response = association.send_to(target, b"SOCKS UoT V1 Test!").await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("SOCKS UoT V1 Test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] ✓ SOCKS UoT V1 basic test passed!");
    Ok(())
}

/// Test SOCKS UoT V1 with multiple packets
#[tokio::test]
async fn test_socks_uot_v1_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_socks_uot_v1_multiple_packets().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send multiple packets
    for i in 0..5 {
        let msg = format!("SOCKS Packet #{}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        let response_str = std::str::from_utf8(&response)?;

        assert!(response_str.contains(&msg));
        assert!(response_str.ends_with(" [ECHO]"));
        eprintln!("[TEST] Packet {} OK", i);
    }

    eprintln!("[TEST] ✓ SOCKS UoT V1 multiple packets test passed!");
    Ok(())
}

/// Test SOCKS UoT V1 multi-destination
#[tokio::test]
async fn test_socks_uot_v1_multi_destination() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (ip, port), first, second) = start_socks_uot_v1_multi_destination().await?;
    sleep(Duration::from_millis(200)).await;
    let association = Socks5UdpAssociation::connect(&ip, port).await?;
    for ((host, port), msg) in [(first, "To Server 1"), (second, "To Server 2")] {
        let target: SocketAddr = format!("{host}:{port}").parse()?;
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert!(std::str::from_utf8(&response)?.contains(msg));
    }

    eprintln!("[TEST] ✓ SOCKS UoT V1 multi-destination test passed!");
    Ok(())
}

// SOCKS UoT V2 TESTS

/// Test SOCKS UoT V2 - basic functionality
#[tokio::test]
async fn test_socks_uot_v2_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_socks_uot_v2_basic().await?;
    sleep(Duration::from_millis(300)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"SOCKS UoT V2 Test!").await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("SOCKS UoT V2 Test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] ✓ SOCKS UoT V2 basic test passed!");
    Ok(())
}

/// Test SOCKS UoT V2 with multiple packets
#[tokio::test]
async fn test_socks_uot_v2_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_socks_uot_v2_multiple_packets().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    for i in 0..5 {
        let msg = format!("SOCKS V2 Packet #{}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        let response_str = std::str::from_utf8(&response)?;

        assert!(response_str.contains(&msg));
        assert!(response_str.ends_with(" [ECHO]"));
        eprintln!("[TEST] Packet {} OK", i);
    }

    eprintln!("[TEST] ✓ SOCKS UoT V2 multiple packets test passed!");
    Ok(())
}

// COMBINED TESTS

/// Test SOCKS UoT with various packet sizes
#[tokio::test]
async fn test_socks_uot_various_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_socks_uot_v1_multiple_packets().await?;
    sleep(Duration::from_millis(200)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
    check_packet_sizes(association, target).await
}

async fn check_packet_sizes(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    target: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    // Test various sizes
    let sizes = [1, 10, 100, 500, 1000, 2000, 4000, 8000];

    for &size in &sizes {
        let payload: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        let response = association.send_to(target, &payload).await?;

        assert_eq!(response.len(), payload.len() + 7, "Size {} failed", size);
        assert_eq!(&response[..payload.len()], &payload[..]);
        eprintln!("[TEST] {} bytes OK", size);
    }

    eprintln!("[TEST] ✓ SOCKS UoT various sizes test passed!");
    Ok(())
}

/// Test that SOCKS server config parses correctly
#[tokio::test]
async fn test_socks_uot_config_parses() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = PortHelper::new();
    let (blazecore_ip, blazecore_port) = port_helper.get_listener_port();

    let blazecore_config = format!(
        include_str!("socks_uot_integration/socks_uot_config_parses_blazecore.json.in"),
        blazecore_ip, blazecore_port
    );

    let (_blazecore_guard, _blazecore_config_file) = start_blazecore_server(&blazecore_config)?;

    port_helper.wait_for_all_ports().await?;

    eprintln!("[TEST] ✓ SOCKS server started successfully with UoT support");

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

async fn start_socks_uot_v1_basic() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = socks_uot_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = socks_uot_v1_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

async fn start_socks_uot_v1_multiple_packets()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = socks_uot_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = socks_uot_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

async fn start_socks_uot_v1_multi_destination()
-> common::TestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target1 = port_helper.get_port();
    let udp_target2 = port_helper.get_port();
    let echo_server1 = start_udp_echo_server(&udp_target1.0, udp_target1.1).await?;
    let echo_server2 = start_udp_echo_server(&udp_target2.0, udp_target2.1).await?;
    let blazecore_config = socks_uot_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = socks_uot_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server2, echo_server1],
    };
    Ok((servers, peer_socks, udp_target1, udp_target2))
}

async fn start_socks_uot_v2_basic() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = socks_uot_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = socks_uot_v2_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

async fn start_socks_uot_v2_multiple_packets()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = socks_uot_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = socks_uot_v2_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

fn socks_uot_blazecore_settings((blazecore_ip, blazecore_port): &RelayAddress) -> String {
    format!(
        include_str!("socks_uot_integration/socks_uot_config_parses_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

fn socks_uot_v1_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("socks_uot_integration/socks_uot_v1_basic_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port
    )
}

fn socks_uot_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("socks_uot_integration/socks_uot_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port
    )
}

fn socks_uot_v2_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("socks_uot_integration/socks_uot_v2_basic_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port
    )
}

fn socks_uot_v2_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("socks_uot_integration/socks_uot_v2_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ip, blazecore_port
    )
}
