/// Integration tests for Shadowsocks Client UDP-over-TCP (UoT) support
///
/// These tests verify blazecore acting as a Shadowsocks CLIENT with UDP support,
/// which is the newly implemented functionality. The tests cover:
///
/// 1. BlazeCore as Shadowsocks client connecting to external SS server with UoT
/// 2. Cross-protocol UDP: VLESS server (SessionBased) -> SS client (MultiDirectional)
/// 3. UDP disabled scenarios on client side
/// 4. Various chain configurations with UDP
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{
    start_blazecore_server, start_singbox_server as start_singbox_ss_server,
};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use std::time::Duration;

// BLAZECORE AS SHADOWSOCKS CLIENT TESTS

/// Test: BlazeCore SS server + SS client chain with UDP support
///
/// This tests the newly implemented client UDP support in ShadowsocksTcpHandler.
/// Architecture:
///   sing-box SOCKS5 (UoT client) -> blazecore SS server -> blazecore SS client (UoT) -> sing-box SS server -> UDP echo
///
/// The flow:
/// 1. Test client does SOCKS5 UDP ASSOCIATE to sing-box
/// 2. sing-box converts UDP to UoT and sends to blazecore SS server
/// 3. blazecore SS server receives UoT, chains to blazecore SS client
/// 4. blazecore SS client sends UoT to final sing-box SS server
/// 5. sing-box SS server sends UDP to echo server
#[tokio::test]
async fn test_blazecore_ss_client_uot_v1() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_client_uot_v1().await?;
    // Test UDP through the chain
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association
        .send_to(target, b"Hello from blazecore SS client!")
        .await?;

    assert_eq!(response, b"Hello from blazecore SS client! [ECHO]");

    eprintln!("[TEST] blazecore SS client UoT V1 test passed!");
    Ok(())
}

/// Test: BlazeCore SS server + SS client chain with udp_enabled: false on client - should reject UoT
///
/// Architecture:
///   sing-box SOCKS5 (UoT client) -> blazecore SS server -> blazecore SS client (udp_enabled: false) -> sing-box SS server
///
/// When blazecore SS client has udp_enabled: false, it should reject UoT connections.
#[tokio::test]
async fn test_blazecore_ss_client_udp_disabled() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_client_udp_disabled().await?;
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
    let error = association
        .send_to_with_timeout(
            common::socks5::SocksDestination::Ip(target),
            b"must not arrive",
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    Ok(())
}

/// Test: BlazeCore SS server + SS client chain with multiple UDP packets
///
/// Architecture:
///   sing-box SOCKS5 (UoT client) -> blazecore SS server -> blazecore SS client (UoT) -> sing-box SS server -> UDP echo
#[tokio::test]
async fn test_blazecore_ss_client_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_client_multiple_packets().await?;
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send multiple packets
    for i in 0..5 {
        let msg = format!("Packet #{} from blazecore client", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert_eq!(response, format!("{msg} [ECHO]").into_bytes());
        eprintln!("[TEST] Packet {} OK", i);
    }

    eprintln!("[TEST] Multiple packets test passed!");
    Ok(())
}

/// Test: BlazeCore SS server + SS client chain with chacha20-ietf-poly1305 cipher
///
/// Architecture:
///   sing-box SOCKS5 (UoT client) -> blazecore SS server -> blazecore SS client (UoT) -> sing-box SS server -> UDP echo
#[tokio::test]
async fn test_blazecore_ss_client_chacha20() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_client_chacha20().await?;
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"ChaCha20 test!").await?;
    assert_eq!(response, b"ChaCha20 test! [ECHO]");
    eprintln!("[TEST] ChaCha20 test passed!");
    Ok(())
}

/// Test: BlazeCore SS server + SS client chain with 2022-blake3-aes-256-gcm cipher
///
/// Architecture:
///   sing-box SOCKS5 (UoT client) -> blazecore SS server -> blazecore SS client (UoT) -> sing-box SS server -> UDP echo
#[tokio::test]
async fn test_blazecore_ss_client_2022_blake3() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_client_2022_blake3().await?;
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"2022-blake3 test!").await?;
    assert_eq!(response, b"2022-blake3 test! [ECHO]");
    eprintln!("[TEST] 2022-blake3 test passed!");
    Ok(())
}

// UNIT TESTS FOR CONFIG AND HANDLER

type RelayAddress = (String, u16);
struct Servers {
    _proxies: Vec<ProxyProcess>,
    _echoes: Vec<blazecore_test_support::test_servers::TestServer>,
}

async fn start_ss_client_uot_v1() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let peer_socks = port_helper.get_listener_port();
    let core_ss = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let password_hop1 = "password-first-hop";
    let password_hop2 = "password-second-hop";
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = ss_uot_v1_singbox_ss_settings(&peer_ss, password_hop2);
    let singbox_ss = start_singbox_ss_server(&singbox_ss_config)?;
    let blazecore_config = ss_blazecore_settings(&core_ss, password_hop1, &peer_ss, password_hop2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_socks_config =
        ss_uot_v1_singbox_socks_settings(&peer_socks, &core_ss, password_hop1);
    let singbox_socks = start_singbox_ss_server(&singbox_socks_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_socks, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

fn start_blake3_socks(
    socks: &RelayAddress,
    core: &RelayAddress,
    password: &str,
) -> std::io::Result<ProxyProcess> {
    let config = ss_2022_blake3_singbox_socks_settings(socks, core, password);
    start_singbox_ss_server(&config)
}
async fn start_ss_client_udp_disabled() -> common::TestResult<(Servers, RelayAddress, RelayAddress)>
{
    let mut port_helper = PortHelper::new();
    let peer_socks = port_helper.get_listener_port();
    let core_ss = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let password_hop1 = "password-first-hop";
    let password_hop2 = "password-second-hop";
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = ss_singbox_ss_settings(&peer_ss, password_hop2);
    let singbox_ss = start_singbox_ss_server(&singbox_ss_config)?;
    let blazecore_config =
        ss_udp_disabled_blazecore_settings(&core_ss, password_hop1, &peer_ss, password_hop2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_socks = start_blake3_socks(&peer_socks, &core_ss, password_hop1)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_socks, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

async fn start_ss_client_multiple_packets()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let peer_socks = port_helper.get_listener_port();
    let core_ss = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let password_hop1 = "password-first-hop";
    let password_hop2 = "password-second-hop";
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = ss_singbox_ss_settings(&peer_ss, password_hop2);
    let singbox_ss = start_singbox_ss_server(&singbox_ss_config)?;
    let blazecore_config = ss_blazecore_settings(&core_ss, password_hop1, &peer_ss, password_hop2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_socks = start_blake3_socks(&peer_socks, &core_ss, password_hop1)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_socks, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

async fn start_ss_client_chacha20() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let peer_socks = port_helper.get_listener_port();
    let core_ss = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let password_hop1 = "password-chacha20-hop1";
    let password_hop2 = "password-chacha20-hop2";
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = ss_chacha20_singbox_ss_settings(&peer_ss, password_hop2);
    let singbox_ss = start_singbox_ss_server(&singbox_ss_config)?;
    let blazecore_config =
        ss_chacha20_blazecore_settings(&core_ss, password_hop1, &peer_ss, password_hop2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_socks = start_blake3_socks(&peer_socks, &core_ss, password_hop1)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_socks, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

async fn start_ss_client_2022_blake3() -> common::TestResult<(Servers, RelayAddress, RelayAddress)>
{
    let password_hop1 = "test-blake3-password-hop1-xxxxx";
    let password_hop2 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let mut port_helper = PortHelper::new();
    let peer_socks = port_helper.get_listener_port();
    let core_ss = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = ss_2022_blake3_singbox_ss_settings(&peer_ss, password_hop2);
    let singbox_ss = start_singbox_ss_server(&singbox_ss_config)?;
    let blazecore_config =
        ss_2022_blake3_blazecore_settings(&core_ss, password_hop1, &peer_ss, password_hop2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_socks = start_blake3_socks(&peer_socks, &core_ss, password_hop1)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_socks, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

fn ss_uot_v1_singbox_ss_settings(
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_uot_v1_singbox_ss.json.in"),
        singbox_ss_ip, singbox_ss_port, password_hop2
    )
}

fn ss_blazecore_settings(
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_blazecore.json.in"),
        blazecore_ss_ip,
        blazecore_ss_port,
        password_hop1,
        singbox_ss_ip,
        singbox_ss_port,
        password_hop2
    )
}

fn ss_uot_v1_singbox_socks_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_uot_v1_singbox_socks.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ss_ip, blazecore_ss_port, password_hop1
    )
}

fn ss_singbox_ss_settings(
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_singbox_ss.json.in"),
        singbox_ss_ip, singbox_ss_port, password_hop2
    )
}

fn ss_udp_disabled_blazecore_settings(
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_udp_disabled_blazecore.json.in"),
        blazecore_ss_ip,
        blazecore_ss_port,
        password_hop1,
        singbox_ss_ip,
        singbox_ss_port,
        password_hop2
    )
}

fn ss_2022_blake3_singbox_socks_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_2022_blake3_singbox_socks.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ss_ip, blazecore_ss_port, password_hop1
    )
}

fn ss_chacha20_singbox_ss_settings(
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_chacha20_singbox_ss.json.in"),
        singbox_ss_ip, singbox_ss_port, password_hop2
    )
}

fn ss_chacha20_blazecore_settings(
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_chacha20_blazecore.json.in"),
        blazecore_ss_ip,
        blazecore_ss_port,
        password_hop1,
        singbox_ss_ip,
        singbox_ss_port,
        password_hop2
    )
}

fn ss_2022_blake3_singbox_ss_settings(
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_2022_blake3_singbox_ss.json.in"),
        singbox_ss_ip, singbox_ss_port, password_hop2
    )
}

fn ss_2022_blake3_blazecore_settings(
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    password_hop1: &str,
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
    password_hop2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_2022_blake3_blazecore.json.in"),
        blazecore_ss_ip,
        blazecore_ss_port,
        password_hop1,
        singbox_ss_ip,
        singbox_ss_port,
        password_hop2
    )
}

type ProxyProcess = (common::process::ProcessGuard, tempfile::NamedTempFile);
fn running_chain(proxies: [ProxyProcess; 3], echo: common::test_servers::TestServer) -> Servers {
    Servers {
        _proxies: proxies.into(),
        _echoes: vec![echo],
    }
}
