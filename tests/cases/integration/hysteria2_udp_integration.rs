/// Integration tests for Hysteria2 UDP relay functionality
///
/// Test Architecture:
/// ==================
/// These tests verify that blazecore correctly implements UDP relay over Hysteria2 QUIC.
///
/// Test Chain:
/// UDP Client -> sing-box SOCKS5 (UDP ASSOCIATE) -> Hysteria2 client -> blazecore Hysteria2 server -> UDP echo server
///
/// Key Protocol Points:
/// 1. Client establishes SOCKS5 UDP ASSOCIATE with sing-box
/// 2. sing-box forwards UDP packets via Hysteria2 to blazecore
/// 3. blazecore Hysteria2 server relays UDP to the target (echo server)
/// 4. Response flows back through the same path
use blazecore_test_support as common;

use common::certs::generate_test_cert_files;
use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{ProcessGuard, start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use tempfile::NamedTempFile;

/// Start sing-box with SOCKS5 inbound (UDP enabled) and Hysteria2 outbound
fn start_singbox_hysteria2_socks_client(
    (socks_ip, socks_port): &RelayAddress,
    (hysteria2_ip, hysteria2_port): &RelayAddress,
    password: &str,
) -> std::io::Result<(ProcessGuard, NamedTempFile)> {
    let config = format!(
        include_str!("hysteria2_udp_integration/start_singbox_hysteria2_socks_client.json.in"),
        socks_ip, socks_port, hysteria2_ip, hysteria2_port, password
    );

    start_singbox_server(&config)
}

// HYSTERIA2 UDP RELAY TESTS

/// Test basic UDP relay through Hysteria2
/// Chain: UDP client -> sing-box SOCKS5 -> Hysteria2 -> blazecore Hysteria2 server -> UDP echo
#[tokio::test]
async fn test_hysteria2_udp_relay_basic() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks_ip, socks_port), (echo_ip, echo_port)) =
        start_relay("test_hysteria2_udp_password").await?;
    // Do SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&socks_ip, socks_port).await?;
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;

    // Send a test packet
    let response = association.send_to(target, b"Hello Hysteria2 UDP!").await?;
    check_echo(response)
}

fn check_echo(response: Vec<u8>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {}", response_str);

    assert!(
        response_str.starts_with("Hello Hysteria2 UDP!"),
        "Response should contain our message"
    );
    assert!(
        response_str.contains("[ECHO"),
        "Response should contain echo marker"
    );

    eprintln!("[TEST] Hysteria2 UDP relay basic test PASSED");
    Ok(())
}

/// Test multiple UDP packets through Hysteria2
#[tokio::test]
async fn test_hysteria2_udp_relay_multiple_packets()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks_ip, socks_port), (echo_ip, echo_port)) =
        start_relay("test_hysteria2_udp_multi").await?;
    // Do SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&socks_ip, socks_port).await?;
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;

    // Send multiple packets
    for i in 0..20 {
        let msg = format!("Packet-{:04}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        let response_str = std::str::from_utf8(&response)?;
        assert!(response_str.contains(&msg), "Packet {} mismatch", i);

        if i % 5 == 0 {
            eprintln!("[TEST] Packet {} OK", i);
        }
    }

    eprintln!("[TEST] Hysteria2 UDP relay multiple packets test PASSED (20 packets)");
    Ok(())
}

/// Test various UDP packet sizes through Hysteria2
#[tokio::test]
async fn test_hysteria2_udp_relay_various_sizes()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks_ip, socks_port), (echo_ip, echo_port)) =
        start_relay("test-password").await?;
    // Do SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&socks_ip, socks_port).await?;
    let target: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;

    // Test various sizes (small to medium - QUIC max datagram size limits large packets)
    let sizes = [1, 10, 100, 500, 1000];
    check_packet_sizes(association, target, sizes).await?;

    eprintln!("[TEST] Hysteria2 UDP relay various sizes test PASSED");
    Ok(())
}

async fn check_packet_sizes(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    target: std::net::SocketAddr,
    sizes: [usize; 5],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for &size in &sizes {
        let payload: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        let response = association.send_to(target, &payload).await?;

        // Response is payload + " [ECHO-N]" (variable length)
        assert!(
            response.len() > payload.len(),
            "Response should be larger than payload for size {}",
            size
        );
        assert_eq!(
            &response[..payload.len()],
            &payload[..],
            "Payload mismatch for size {}",
            size
        );
        eprintln!("[TEST] {} bytes OK", size);
    }
    Ok(())
}

/// Test UDP relay to multiple destinations through same Hysteria2 connection
#[tokio::test]
async fn test_hysteria2_udp_relay_multi_destination()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_servers, (socks_ip, socks_port), (echo_ip1, echo_port1), (echo_ip2, echo_port2)) =
        start_hysteria2_udp_relay_multi_destination().await?;
    // Do SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&socks_ip, socks_port).await?;

    let targets = [
        (
            format!("{echo_ip1}:{echo_port1}").parse::<SocketAddr>()?,
            "Server1",
        ),
        (
            format!("{echo_ip2}:{echo_port2}").parse::<SocketAddr>()?,
            "Server2",
        ),
    ];
    check_destinations(&association, &targets).await?;
    check_interleaved(&association, &targets).await?;

    eprintln!("[TEST] Hysteria2 UDP relay multi-destination test PASSED");
    Ok(())
}

async fn check_destinations(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    targets: &[(SocketAddr, &str)],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Send to each destination
    for (target, name) in targets {
        let msg = format!("Hello {}", name);
        let response = association.send_to(*target, msg.as_bytes()).await?;
        let response_str = std::str::from_utf8(&response)?;
        assert!(
            response_str.contains(&msg),
            "Response should contain message for {}",
            name
        );
        eprintln!("[TEST] {} responded correctly", name);
    }
    Ok(())
}

async fn check_interleaved(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    targets: &[(SocketAddr, &str)],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Interleave packets to different destinations
    for i in 0..5 {
        for (target, name) in targets {
            let msg = format!("{}-round-{}", name, i);
            let response = association.send_to(*target, msg.as_bytes()).await?;
            assert!(std::str::from_utf8(&response)?.contains(&msg));
        }
    }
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

async fn start_hysteria2_udp_relay_multi_destination()
-> common::SendTestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_quic_listener_port();
    let socks_addr = port_helper.get_listener_port();
    let (echo1, echo2) = (port_helper.get_port(), port_helper.get_port());
    let password = "test_hysteria2_udp_multidest";
    let echo_server1 = start_udp_echo_server(&echo1.0, echo1.1).await?;
    let echo_server2 = start_udp_echo_server(&echo2.0, echo2.1).await?;
    let (cert, key) = generate_test_cert_files()?;
    let blazecore_config = hysteria2_settings(&core_addr, (&cert, &key), password);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_hysteria2_socks_client(&socks_addr, &core_addr, password)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key, cert],
        _echoes: vec![echo_server2, echo_server1],
    };
    Ok((servers, socks_addr, echo1, echo2))
}

fn hysteria2_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert, key): (&tempfile::TempPath, &tempfile::TempPath),
    password: &str,
) -> String {
    format!(
        include_str!("hysteria2_udp_integration/hysteria2_udp_relay_server.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(**cert),
        serde_json::json!(**key),
        password
    )
}

async fn start_relay(
    password: &str,
) -> common::SendTestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_quic_listener_port();
    let socks_addr = port_helper.get_listener_port();
    let echo_addr = port_helper.get_port();

    let echo_server = start_udp_echo_server(&echo_addr.0, echo_addr.1).await?;
    let (cert, key) = generate_test_cert_files()?;
    let blazecore_config = hysteria2_settings(&core_addr, (&cert, &key), password);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_hysteria2_socks_client(&socks_addr, &core_addr, password)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key, cert],
        _echoes: vec![echo_server],
    };
    Ok((servers, socks_addr, echo_addr))
}
