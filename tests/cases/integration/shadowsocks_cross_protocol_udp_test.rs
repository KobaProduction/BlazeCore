/// Integration tests for Cross-Protocol UDP support
///
/// These tests verify the cross-protocol UDP bridging functionality:
/// - SessionToMulti: VLESS/VMess server (XUDP) -> Shadowsocks client (UoT)
/// - MultiToSession: Shadowsocks server (UoT) -> VLESS/VMess client (XUDP)
///
/// This tests the newly added cross-protocol variants in TcpClientUdpSetupResult
/// and the copy_session_to_sourced / copy_targeted_to_session functions.
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{start_blazecore_server, start_singbox_server as start_singbox};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::sleep;

const TEST_PASSWORD: &str = "cross-protocol-test-password";
const VLESS_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

// CROSS-PROTOCOL TESTS

/// Test: VLESS server (blazecore, XUDP) -> Shadowsocks client (blazecore, UoT) -> SS server (sing-box)
///
/// This tests the SessionToMulti cross-protocol variant.
/// Architecture:
///   sing-box VLESS client (XUDP) -> blazecore VLESS server -> blazecore SS client (UoT) -> sing-box SS server -> UDP echo
///
/// The blazecore VLESS server receives SessionBased UDP, and the blazecore SS client
/// outputs MultiDirectional (Sourced) UDP. This requires copy_session_to_sourced().
#[tokio::test]
async fn test_vless_server_to_ss_client_cross_protocol() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_vless_server_to_ss_client_cross_protocol().await?;
    sleep(Duration::from_millis(500)).await;

    // Test UDP through the cross-protocol chain
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association
        .send_to(target, b"Cross-protocol VLESS->SS test!")
        .await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("Cross-protocol VLESS->SS test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] VLESS server -> SS client cross-protocol test passed!");
    Ok(())
}

/// Test: Shadowsocks server (blazecore, UoT) -> VLESS client (blazecore, XUDP) -> VLESS server (sing-box)
///
/// This tests the MultiToSession cross-protocol variant.
/// Architecture:
///   sing-box SS client (UoT) -> blazecore SS server -> blazecore VLESS client (XUDP) -> sing-box VLESS server -> UDP echo
///
/// The blazecore SS server receives MultiDirectional (Targeted) UDP, and the blazecore VLESS client
/// outputs SessionBased UDP. This requires copy_targeted_to_session().
#[tokio::test]
async fn test_ss_server_to_vless_client_cross_protocol() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_server_to_vless_client_cross_protocol().await?;
    sleep(Duration::from_millis(500)).await;

    // Test UDP through the cross-protocol chain
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association
        .send_to(target, b"Cross-protocol SS->VLESS test!")
        .await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("Cross-protocol SS->VLESS test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] SS server -> VLESS client cross-protocol test passed!");
    Ok(())
}

/// Test: Double hop - SS server -> SS client -> different SS server
///
/// This tests same-protocol chaining (MultiDirectional -> MultiDirectional).
#[tokio::test]
async fn test_ss_to_ss_chain() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_ss_to_ss_chain().await?;
    sleep(Duration::from_millis(500)).await;

    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    let response = association.send_to(target, b"SS chain test!").await?;

    let response_str = std::str::from_utf8(&response)?;
    assert!(response_str.contains("SS chain test!"));
    eprintln!("[TEST] SS chain test passed!");
    Ok(())
}

type RelayAddress = (String, u16);
struct Servers {
    _proxies: Vec<ProxyProcess>,
    _echoes: Vec<blazecore_test_support::test_servers::TestServer>,
}

async fn start_vless_server_to_ss_client_cross_protocol()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_ss = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss_config = vless_to_ss_singbox_ss_settings(&peer_ss);
    let singbox_ss = start_singbox(&singbox_ss_config)?;
    let blazecore_config = vless_to_ss_blazecore_settings(&core_vless, &peer_ss);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_client_config = vless_to_ss_singbox_client_settings(&peer_socks, &core_vless);
    let singbox_client = start_singbox(&singbox_client_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_client, blazecore, singbox_ss], echo_server);
    Ok((servers, peer_socks, udp_target))
}

async fn start_ss_server_to_vless_client_cross_protocol()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_ss = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_vless_config = ss_to_vless_singbox_vless_settings(&peer_vless);
    let singbox_vless = start_singbox(&singbox_vless_config)?;
    let blazecore_config = ss_to_vless_blazecore_settings(&core_ss, &peer_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_client_config = ss_uot_v1_singbox_socks_settings(&peer_socks, &core_ss);
    let singbox_client = start_singbox(&singbox_client_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_client, blazecore, singbox_vless], echo_server);
    Ok((servers, peer_socks, udp_target))
}

async fn start_ss_to_ss_chain() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_ss1 = port_helper.get_listener_port();
    let peer_ss2 = port_helper.get_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let password1 = "password-hop-1";
    let password2 = "password-hop-2";
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let singbox_ss2_config = ss_singbox_ss_settings(&peer_ss2, password2);
    let singbox_ss2 = start_singbox(&singbox_ss2_config)?;
    let blazecore_config = ss_blazecore_settings(&core_ss1, password1, &peer_ss2, password2);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_client_config =
        ss_2022_blake3_singbox_socks_settings(&peer_socks, &core_ss1, password1);
    let singbox_client = start_singbox(&singbox_client_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = running_chain([singbox_client, blazecore, singbox_ss2], echo_server);
    Ok((servers, peer_socks, udp_target))
}

fn vless_to_ss_singbox_ss_settings((singbox_ss_ip, singbox_ss_port): &RelayAddress) -> String {
    format!(
        include_str!(
            "shadowsocks_cross_protocol_udp_test/vless_server_to_ss_client_cross_protocol_singbox_ss.json.in"
        ),
        singbox_ss_ip, singbox_ss_port, TEST_PASSWORD
    )
}

fn vless_to_ss_blazecore_settings(
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
    (singbox_ss_ip, singbox_ss_port): &RelayAddress,
) -> String {
    format!(
        include_str!(
            "shadowsocks_cross_protocol_udp_test/vless_server_to_ss_client_cross_protocol_blazecore.json.in"
        ),
        blazecore_vless_ip,
        blazecore_vless_port,
        VLESS_UUID,
        singbox_ss_ip,
        singbox_ss_port,
        TEST_PASSWORD
    )
}

fn vless_to_ss_singbox_client_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_vless_ip, blazecore_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!(
            "shadowsocks_cross_protocol_udp_test/vless_server_to_ss_client_cross_protocol_singbox_client.json.in"
        ),
        singbox_socks_ip, singbox_socks_port, blazecore_vless_ip, blazecore_vless_port, VLESS_UUID
    )
}

fn ss_to_vless_singbox_vless_settings(
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!(
            "shadowsocks_cross_protocol_udp_test/ss_server_to_vless_client_cross_protocol_singbox_vless.json.in"
        ),
        singbox_vless_ip, singbox_vless_port, VLESS_UUID
    )
}

fn ss_to_vless_blazecore_settings(
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
    (singbox_vless_ip, singbox_vless_port): &RelayAddress,
) -> String {
    format!(
        include_str!(
            "shadowsocks_cross_protocol_udp_test/ss_server_to_vless_client_cross_protocol_blazecore.json.in"
        ),
        blazecore_ss_ip,
        blazecore_ss_port,
        TEST_PASSWORD,
        singbox_vless_ip,
        singbox_vless_port,
        VLESS_UUID
    )
}

fn ss_uot_v1_singbox_socks_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ss_ip, blazecore_ss_port): &RelayAddress,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_uot_v1_singbox_socks.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ss_ip, blazecore_ss_port, TEST_PASSWORD
    )
}

fn ss_singbox_ss_settings(
    (singbox_ss2_ip, singbox_ss2_port): &RelayAddress,
    password2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_singbox_ss.json.in"),
        singbox_ss2_ip, singbox_ss2_port, password2
    )
}

fn ss_blazecore_settings(
    (blazecore_ss1_ip, blazecore_ss1_port): &RelayAddress,
    password1: &str,
    (singbox_ss2_ip, singbox_ss2_port): &RelayAddress,
    password2: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_blazecore.json.in"),
        blazecore_ss1_ip,
        blazecore_ss1_port,
        password1,
        singbox_ss2_ip,
        singbox_ss2_port,
        password2
    )
}

fn ss_2022_blake3_singbox_socks_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ss1_ip, blazecore_ss1_port): &RelayAddress,
    password1: &str,
) -> String {
    format!(
        include_str!("shadowsocks_client_udp_test/ss_2022_blake3_singbox_socks.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_ss1_ip, blazecore_ss1_port, password1
    )
}

type ProxyProcess = (common::process::ProcessGuard, tempfile::NamedTempFile);
fn running_chain(proxies: [ProxyProcess; 3], echo: common::test_servers::TestServer) -> Servers {
    Servers {
        _proxies: proxies.into(),
        _echoes: vec![echo],
    }
}
