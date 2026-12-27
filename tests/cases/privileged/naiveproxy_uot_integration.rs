/// Integration tests for NaiveProxy UDP-over-TCP (UoT) protocol
///
/// NaiveProxy supports UDP traffic tunneling via the sing-box UoT protocol:
/// - V1: Multi-destination mode (sp.udp-over-tcp.arpa)
/// - V2: Connect mode with single destination (sp.v2.udp-over-tcp.arpa)
///
/// Test architecture:
/// sing-box (SOCKS inbound + naive outbound with UoT)
///   -> blazecore NaiveProxy server (inside TLS)
///   -> UDP target
use blazecore_test_support as common;

use common::certs::generate_ca_signed_cert_bundle_files;
use common::port_helper::PortHelper;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{
    ProcessGuard, SingBoxCapability, singbox_fixture_hosts, start_blazecore_server,
    start_singbox_server_with,
};
use common::test_servers::start_udp_echo_server;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::time::{sleep, timeout};

/// Helper to start a sing-box proxy server with naive outbound support
fn start_singbox_server(config: &str) -> std::io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    let mut config: serde_json::Value = serde_json::from_str(config)?;
    config["dns"] = singbox_fixture_hosts("naive.test", "127.0.0.1");
    start_singbox_server_with(&config.to_string(), SingBoxCapability::NaiveOutbound, &[])
}

// NaiveProxy UoT V2 TESTS (Connect mode - default for sing-box)

/// Test NaiveProxy UoT V2 - basic functionality
/// Architecture: singbox(socks + naive outbound w/ uot) -> blazecore(tls + naiveproxy) -> udp echo
///
/// Note: Requires sing-box compiled with libcronet for naive outbound support.
/// Run with: sudo LD_LIBRARY_PATH=/tmp cargo test --test naiveproxy_uot_integration
/// Prerequisites:
/// - Build sing-box with: go build -tags "with_naive_outbound,with_purego" ./cmd/sing-box
/// - Download libcronet.so from https://github.com/sagernet/cronet-go/releases
/// - The generated private CA is passed directly to sing-box
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_v2_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_uot_v2_basic().await?;
    sleep(Duration::from_millis(500)).await;

    // Use SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send test packet
    let response = association
        .send_to(target, b"NaiveProxy UoT V2 Test!")
        .await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("NaiveProxy UoT V2 Test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] NaiveProxy UoT V2 basic test passed!");
    Ok(())
}

/// Test NaiveProxy UoT V2 with multiple packets
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_v2_multiple_packets() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_uot_v2_multiple_packets().await?;
    sleep(Duration::from_millis(500)).await;

    // Use SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send multiple packets
    for i in 0..5 {
        let msg = format!("NaiveProxy UoT V2 Packet #{}", i);
        let response = association.send_to(target, msg.as_bytes()).await?;
        let response_str = std::str::from_utf8(&response)?;
        assert!(response_str.contains(&msg));
        assert!(response_str.ends_with(" [ECHO]"));
        eprintln!("[TEST] Packet {} OK", i);
    }

    eprintln!("[TEST] NaiveProxy UoT V2 multiple packets test passed!");
    Ok(())
}

// NaiveProxy UoT V1 TESTS (Multi-destination mode)

/// Test NaiveProxy UoT V1 - basic functionality
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_v1_basic() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_uot_v1_basic().await?;
    sleep(Duration::from_millis(500)).await;

    // Use SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Send test packet
    let response = association
        .send_to(target, b"NaiveProxy UoT V1 Test!")
        .await?;

    let response_str = std::str::from_utf8(&response)?;
    eprintln!("[TEST] Response: {:?}", response_str);
    assert!(response_str.contains("NaiveProxy UoT V1 Test!"));
    assert!(response_str.ends_with(" [ECHO]"));

    eprintln!("[TEST] NaiveProxy UoT V1 basic test passed!");
    Ok(())
}

/// Test NaiveProxy UoT V1 multi-destination
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_v1_multi_destination() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (ip, port), first, second) = start_uot_v1_multi_destination().await?;
    sleep(Duration::from_millis(500)).await;
    let association = Socks5UdpAssociation::connect(&ip, port).await?;
    for ((host, port), msg) in [
        (first, "NaiveProxy Dest 1!"),
        (second, "NaiveProxy Dest 2!"),
    ] {
        let target: SocketAddr = format!("{host}:{port}").parse()?;
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert!(std::str::from_utf8(&response)?.contains(msg));
    }

    eprintln!("[TEST] NaiveProxy UoT V1 multi-destination test passed!");
    Ok(())
}

// NaiveProxy UoT EDGE CASES

/// Test that NaiveProxy UoT is rejected when udp_enabled is false
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_disabled() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_uot_disabled().await?;
    sleep(Duration::from_millis(500)).await;

    // Try SOCKS5 UDP ASSOCIATE - this should work but actual UDP should fail
    let associate_result =
        Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await;
    if let Ok(association) = associate_result {
        let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;
        let result = timeout(Duration::from_secs(3), association.send_to(target, b"Test")).await;
        assert!(
            !matches!(result, Ok(Ok(_))),
            "UoT was not rejected when udp_enabled=false!"
        );
    }

    eprintln!("[TEST] NaiveProxy UoT disabled test passed (UDP correctly rejected)!");
    Ok(())
}

/// Test NaiveProxy UoT with various packet sizes
#[tokio::test]
#[ignore = "manual test requires a Naive-enabled sing-box build and libcronet"]
async fn test_naiveproxy_uot_various_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let (_servers, (singbox_socks_ip, singbox_socks_port), (udp_echo_ip, udp_echo_port)) =
        start_uot_v2_multiple_packets().await?;
    sleep(Duration::from_millis(500)).await;

    // Use SOCKS5 UDP ASSOCIATE
    let association = Socks5UdpAssociation::connect(&singbox_socks_ip, singbox_socks_port).await?;
    let target: SocketAddr = format!("{udp_echo_ip}:{udp_echo_port}").parse()?;

    // Test various sizes
    let sizes = [1, 10, 100, 500, 1000];
    for size in sizes {
        let msg: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
        let response = association.send_to(target, &msg).await?;
        // Echo server appends " [ECHO]" so response is larger
        assert!(response.len() >= size);
        eprintln!("[TEST] Size {} OK", size);
    }

    eprintln!("[TEST] NaiveProxy UoT various sizes test passed!");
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

async fn start_uot_v2_basic() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path, ca_path) = generate_ca_signed_cert_bundle_files("naive.test")?;
    let blazecore_config = uot_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = uot_v2_basic_singbox_settings(&peer_socks, &core_addr, &ca_path);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![ca_path, key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

async fn start_uot_v2_multiple_packets() -> common::TestResult<(Servers, RelayAddress, RelayAddress)>
{
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path, ca_path) = generate_ca_signed_cert_bundle_files("naive.test")?;
    let blazecore_config = uot_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = uot_singbox_settings(&peer_socks, &core_addr, &ca_path);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![ca_path, key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

async fn start_uot_v1_basic() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let servers =
        start_v1_proxies(&mut port_helper, &core_addr, &peer_socks, vec![echo_server]).await?;
    Ok((servers, peer_socks, udp_target))
}

async fn start_uot_v1_multi_destination()
-> common::TestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target1 = port_helper.get_port();
    let udp_target2 = port_helper.get_port();
    let echo_server1 = start_udp_echo_server(&udp_target1.0, udp_target1.1).await?;
    let echo_server2 = start_udp_echo_server(&udp_target2.0, udp_target2.1).await?;
    let echoes = vec![echo_server2, echo_server1];
    let servers = start_v1_proxies(&mut port_helper, &core_addr, &peer_socks, echoes).await?;
    Ok((servers, peer_socks, udp_target1, udp_target2))
}

async fn start_v1_proxies(
    port_helper: &mut PortHelper,
    core_addr: &RelayAddress,
    peer_socks: &RelayAddress,
    echoes: Vec<blazecore_test_support::test_servers::TestServer>,
) -> common::TestResult<Servers> {
    let (cert_path, key_path, ca_path) = generate_ca_signed_cert_bundle_files("naive.test")?;
    let blazecore_config = uot_blazecore_settings(core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = uot_v1_multi_destination_singbox_settings(peer_socks, core_addr, &ca_path);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    Ok(Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![ca_path, key_path, cert_path],
        _echoes: echoes,
    })
}

async fn start_uot_disabled() -> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path, ca_path) = generate_ca_signed_cert_bundle_files("naive.test")?;
    let blazecore_config = uot_disabled_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = uot_singbox_settings(&peer_socks, &core_addr, &ca_path);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![ca_path, key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

fn uot_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("naiveproxy_uot_integration/naiveproxy_uot_blazecore.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
    )
}

fn uot_v2_basic_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
    ca_path: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("naiveproxy_uot_integration/naiveproxy_uot_v2_basic_singbox.json.in"),
        singbox_socks_ip,
        singbox_socks_port,
        blazecore_ip,
        blazecore_port,
        ca_path.to_str().unwrap()
    )
}

fn uot_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
    ca_path: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("naiveproxy_uot_integration/naiveproxy_uot_singbox.json.in"),
        singbox_socks_ip,
        singbox_socks_port,
        blazecore_ip,
        blazecore_port,
        ca_path.to_str().unwrap()
    )
}

fn uot_v1_multi_destination_singbox_settings(
    (singbox_socks_ip, singbox_socks_port): &RelayAddress,
    (blazecore_ip, blazecore_port): &RelayAddress,
    ca_path: &tempfile::TempPath,
) -> String {
    format!(
        include_str!(
            "naiveproxy_uot_integration/naiveproxy_uot_v1_multi_destination_singbox.json.in"
        ),
        singbox_socks_ip,
        singbox_socks_port,
        blazecore_ip,
        blazecore_port,
        ca_path.to_str().unwrap()
    )
}

fn uot_disabled_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
    (cert_path, key_path): (&tempfile::TempPath, &tempfile::TempPath),
) -> String {
    format!(
        include_str!("naiveproxy_uot_integration/naiveproxy_uot_disabled_blazecore.json.in"),
        blazecore_ip,
        blazecore_port,
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
    )
}
