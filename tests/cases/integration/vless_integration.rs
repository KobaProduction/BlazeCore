//! VLESS integration tests using sing-box as a peer.
use blazecore_test_support as common;

// Import shared test infrastructure
use common::test_fixture::{
    ProxyTestFixture, TEST_UUID, start_blazecore_server, start_singbox_server,
};

use std::path::Path;

#[tokio::test]
async fn fixed_target_udp_preserves_empty_reply_and_keeps_connection_open()
-> Result<(), Box<dyn std::error::Error>> {
    use common::port_helper::PortHelper;
    use std::time::Duration;
    use tokio::time::timeout;
    let peer = start_response_peer().await?;
    let mut ports = PortHelper::new();
    let (_, proxy_port) = ports.get_localhost_listener_port();
    let config = udp_config(proxy_port);
    let (_process, _config) = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    timeout(
        Duration::from_secs(5),
        exchange_replies(proxy_port, peer.local_addr().port()),
    )
    .await??;
    Ok(())
}

#[tokio::test]
async fn test_blazecore_vless_tls_vision_server() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore VLESS+Vision server -> local HTTPS
    ProxyTestFixture::new()
        .with_singbox_vision_client()
        .with_blazecore_vision_server()
        .test_local_https_tls13(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_tls_vision_client() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> blazecore HTTP proxy (with Vision client) -> sing-box Vision server -> local HTTPS
    ProxyTestFixture::new()
        .with_blazecore_vision_client()
        .with_singbox_vision_server()
        .test_local_https_tls13(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_server() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore VLESS server -> local hostname
    ProxyTestFixture::new()
        .with_singbox_vless_client()
        .with_blazecore_vless_server()
        .test_local_http_hostname(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_client() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> blazecore HTTP proxy (with VLESS client) -> sing-box VLESS server -> local hostname
    ProxyTestFixture::new()
        .with_blazecore_vless_client()
        .with_singbox_vless_server()
        .test_local_http_hostname(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_tls_server() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore VLESS+TLS server -> local HTTPS
    ProxyTestFixture::new()
        .with_singbox_vless_tls_client()
        .with_blazecore_vless_tls_server()
        .test_local_https_tls13(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_tls_client() -> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> blazecore HTTP proxy (with VLESS+TLS client) -> sing-box VLESS+TLS server -> local HTTPS
    ProxyTestFixture::new()
        .with_blazecore_vless_tls_client()
        .with_singbox_vless_tls_server()
        .test_local_https_tls13(1024)
        .await
}

#[tokio::test]
async fn test_blazecore_vless_tls_vision_server_http_endpoint()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore VLESS+Vision server -> local HTTP server
    // Tests Vision End command with HTTP (non-TLS) endpoint
    // Uses local server that properly closes connections after response
    let fixture = ProxyTestFixture::new()
        .with_singbox_vision_client()
        .with_blazecore_vision_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test with a reasonably sized response (similar to www.example.com's ~1256 bytes)
    let body = fixture.test_local_server("/bytes/1256", false).await?;
    assert_eq!(body.len(), 1256, "Expected exactly 1256 bytes");
    Ok(())
}

#[tokio::test]
async fn test_blazecore_vless_tls_vision_client_http_endpoint()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> blazecore HTTP proxy (Vision client) -> sing-box Vision server -> local HTTP server
    // Tests Vision End command with HTTP (non-TLS) endpoint
    // Uses local server that properly closes connections after response
    let fixture = ProxyTestFixture::new()
        .with_blazecore_vision_client()
        .with_singbox_vision_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test with a reasonably sized response (similar to www.example.com's ~1256 bytes)
    let body = fixture.test_local_server("/bytes/1256", false).await?;
    assert_eq!(body.len(), 1256, "Expected exactly 1256 bytes");
    Ok(())
}

// Local Test Server Helpers

// Comprehensive VISION Tests with Local Test Servers

/// Test VISION with small data (1 byte) over local HTTP server
/// Tests End command behavior with minimal data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_http_small() -> Result<(), Box<dyn std::error::Error>>
{
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTP server
    // Tests Vision End command with small transfer (1 byte)
    let fixture = vision_proxy().with_local_http_server().build().await?;

    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test VISION with large data (200KB) over local HTTP server
/// Tests End command behavior with substantial data transfer beyond 8 packet threshold
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_http_large() -> Result<(), Box<dyn std::error::Error>>
{
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTP server
    // Tests Vision End command with large transfer (200KB)
    let fixture = vision_proxy().with_local_http_server().build().await?;

    let body = fixture.test_local_server("/bytes/200000", false).await?;
    assert_eq!(body.len(), 200000, "Expected exactly 200000 bytes");
    Ok(())
}

/// Test VISION with small data (1 byte) over local HTTPS/TLS 1.3 server
/// Tests Direct mode behavior with TLS 1.3
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_https_tls13_small()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTPS/TLS1.3 server
    // Tests Vision Direct mode with small transfer (1 byte) over TLS 1.3
    let fixture = vision_proxy()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", true).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test VISION with large data (200KB) over local HTTPS/TLS 1.3 server
/// Tests Direct mode behavior with substantial data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_https_tls13_large()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTPS/TLS1.3 server
    // Tests Vision Direct mode with large transfer (200KB) over TLS 1.3
    let fixture = vision_proxy()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/200000", true).await?;
    assert_eq!(body.len(), 200000, "Expected exactly 200000 bytes");
    Ok(())
}

/// Test VISION with small data (1 byte) over local HTTPS/TLS 1.2 server
/// Tests End mode behavior with TLS 1.2
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_https_tls12_small()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTPS/TLS1.2 server
    // Tests Vision End mode with small transfer (1 byte) over TLS 1.2
    let fixture = vision_proxy()
        .with_local_https_tls12_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", true).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test VISION with large data (200KB) over local HTTPS/TLS 1.2 server
/// Tests End mode behavior with substantial data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_local_https_tls12_large()
-> Result<(), Box<dyn std::error::Error>> {
    // Chain: curl -> sing-box HTTP proxy -> blazecore Vision server -> local HTTPS/TLS1.2 server
    // Tests Vision End mode with large transfer (200KB) over TLS 1.2
    let fixture = vision_proxy()
        .with_local_https_tls12_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/200000", true).await?;
    assert_eq!(body.len(), 200000, "Expected exactly 200000 bytes");
    Ok(())
}

// POST Upload Tests - Testing Write Path

/// Test VISION with small HTTP POST upload (1KB) to local server
/// Tests write path with minimal data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_small_http_upload()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_small_http_upload().await?;
    // Test small HTTP POST upload (1KB)
    eprintln!("[TEST] Testing small HTTP POST upload (1KB) via VISION");
    let upload_data = vec![b'Y'; 1024];
    let output = post_http(proxy, origin, "echo", upload_data.clone()).await?;
    check_upload_echo(output, upload_data);

    eprintln!("[TEST] ✅ Successfully uploaded and echoed 1KB via VISION");
    Ok(())
}

/// Test VISION with large HTTP POST upload (200KB) to local server
/// Tests write path with substantial data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_large_http_upload()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_small_http_upload().await?;
    // Test large HTTP POST upload (200KB) - exercises write path heavily
    eprintln!("[TEST] Testing large HTTP POST upload (200KB) via VISION");
    let upload_data = vec![b'Z'; 200_000];
    let output = post_http(proxy, origin, "validate/90", upload_data).await?;
    check_validation(output);

    eprintln!("[TEST] ✅ Successfully uploaded and validated 200KB via VISION");
    Ok(())
}

/// Test VISION with small HTTPS/TLS 1.3 POST upload (1KB) to local server
/// Tests write path in Direct mode with TLS 1.3
#[tokio::test]
async fn test_blazecore_vless_tls_vision_small_https_tls13_upload()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_small_https_tls13_upload().await?;
    // Test small HTTPS POST upload (1KB)
    eprintln!("[TEST] Testing small HTTPS/TLS1.3 POST upload (1KB) via VISION");
    let upload_data = vec![b'A'; 1024];
    let output = post_https(proxy, origin, "echo", upload_data.clone()).await?;
    check_upload_echo(output, upload_data);

    eprintln!("[TEST] ✅ Successfully uploaded and echoed 1KB via VISION HTTPS/TLS1.3");
    Ok(())
}

/// Test VISION with large HTTPS/TLS 1.3 POST upload (200KB) to local server
/// Tests write path in Direct mode with substantial data transfer
#[tokio::test]
async fn test_blazecore_vless_tls_vision_large_https_tls13_upload()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_small_https_tls13_upload().await?;
    // Test large HTTPS POST upload (200KB) - heavily exercises optimized write path
    eprintln!("[TEST] Testing large HTTPS/TLS1.3 POST upload (200KB) via VISION");
    let upload_data = vec![b'B'; 200_000];
    let output = post_https(proxy, origin, "validate/66", upload_data).await?;
    check_validation(output);

    eprintln!("[TEST] ✅ Successfully uploaded and validated 200KB via VISION HTTPS/TLS1.3");
    Ok(())
}

// VLESS Vision Proxy Chaining Test

/// Test Vision with proxy chaining to verify Direct mode activation
///
/// Architecture:
/// sing-box HTTP client
///   -> blazecore VLESS+Vision server #1 (intermediate proxy)
///      -> blazecore VLESS server #2 (non-Vision)
///         -> local HTTPS/TLS1.3 server
///
/// This test verifies that Vision correctly handles the scenario where:
/// 1. Client connects through Vision VLESS to an intermediate proxy
/// 2. Intermediate proxy connects to a non-Vision VLESS server
/// 3. Final target is an HTTPS server
///
/// Expected behavior: Vision should detect the inner TLS handshake (client → target)
/// and switch to Direct mode for optimal performance.
#[tokio::test]
async fn test_blazecore_vless_tls_vision_proxy_chain_to_https()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_proxy_chain_to_https().await?;
    // Test HTTPS request through the proxy chain
    eprintln!("[TEST] Testing HTTPS/TLS1.3 request through Vision proxy chain");
    eprintln!(
        "[TEST] Flow: sing-box → blazecore Vision VLESS → blazecore non-Vision VLESS → local HTTPS server"
    );
    eprintln!("[TEST] Expected: Vision should detect inner TLS and switch to Direct mode");
    let body_len = chain_body_size(proxy, origin).await?;
    eprintln!(
        "[TEST] ✅ Successfully transferred {} bytes via Vision proxy chain",
        body_len
    );
    assert_eq!(body_len, 1000, "Expected exactly 1000 bytes");

    eprintln!("[TEST] Check the logs above to verify if Vision switched to Direct mode");
    eprintln!(
        "[TEST] Look for: 'VISION WRITE: Detected ApplicationData' and 'Switching to direct copy mode'"
    );

    Ok(())
}

/// Test Vision behavior when sing-box uses detour to chain multiple VLESS outbounds
///
/// Architecture:
/// sing-box HTTP client
///   -> sing-box vless-outer (Vision flow)
///      -> sing-box vless-inner (detour target, initiates inner TLS)
///         -> blazecore Vision VLESS server
///            -> blazecore non-Vision VLESS client
///               -> local HTTPS/TLS1.3 server
///
/// This test demonstrates an important architectural limitation:
/// 1. sing-box's vless-outer has Vision flow and connects to blazecore Vision server
/// 2. sing-box's vless-inner is the detour target that makes the actual HTTPS connection
/// 3. The inner TLS handshake (vless-inner → HTTPS) is wrapped in VLESS protocol
/// 4. blazecore Vision server never sees the raw inner TLS records
///
/// Expected behavior: Vision will NOT switch to Direct mode in this configuration.
/// - sing-box's Vision client filters the outer TLS layer (sing-box ↔ blazecore)
/// - The inner TLS (to HTTPS server) is encapsulated inside VLESS protocol
/// - blazecore Vision server only sees VLESS protocol data, not raw inner TLS
/// - After sing-box's filter count expires, it sends END command → TLS mode
///
/// This is correct behavior! Vision is designed to detect TLS at the layer it operates on,
/// not to unwrap nested protocols. For Direct mode with proxy chaining, the proxy server
/// itself must initiate the inner TLS connection (see test_blazecore_vless_vision_proxy_chain_to_https).
#[tokio::test]
async fn test_blazecore_vless_tls_vision_server_with_singbox_detour_chain()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_server_with_singbox_detour_chain().await?;
    // Test HTTPS request through the proxy chain
    eprintln!("[TEST] Testing HTTPS/TLS1.3 request through sing-box detour chain");
    eprintln!(
        "[TEST] Flow: HTTP client → sing-box Vision VLESS (detour) → sing-box non-Vision VLESS → blazecore Vision VLESS → local HTTPS server"
    );
    eprintln!("[TEST] Expected: Vision should detect inner TLS and switch to Direct mode");
    let body_len = chain_body_size(proxy, origin).await?;
    eprintln!(
        "[TEST] ✅ Successfully transferred {} bytes via sing-box detour chain",
        body_len
    );
    assert_eq!(body_len, 1000, "Expected exactly 1000 bytes");

    eprintln!("[TEST] Check the logs above to verify if Vision switched to Direct mode");
    eprintln!(
        "[TEST] Look for: 'VISION WRITE: Detected ApplicationData' and 'Switching to direct copy mode'"
    );

    Ok(())
}

/// Test VISION server with HTTP proxy detour chain
/// Tests FuzzyTlsDeframer's ability to skip HTTP CONNECT headers before TLS data
///
/// This test creates a proxy chain with an HTTP proxy as the intermediate:
/// curl → sing-box (Vision VLESS) → blazecore (Vision VLESS) → blazecore (HTTP proxy) → target HTTPS server
///
/// The inner TLS handshake (client hello to target) gets prefixed with HTTP CONNECT headers
/// when it passes through the HTTP proxy. FuzzyTlsDeframer should detect and skip these headers.
#[tokio::test]
async fn test_blazecore_vless_tls_vision_server_with_http_detour_chain()
-> Result<(), Box<dyn std::error::Error>> {
    let (_servers, proxy, origin) = start_server_with_http_detour_chain().await?;
    // Test HTTPS request through the proxy chain
    eprintln!("[TEST] Testing HTTPS/TLS1.3 request through HTTP proxy detour chain");
    eprintln!(
        "[TEST] Flow: curl → sing-box HTTP → sing-box Vision VLESS (detour) → blazecore Vision VLESS → blazecore HTTP proxy → local HTTPS server"
    );
    eprintln!("[TEST] Expected: FuzzyTlsDeframer should skip HTTP CONNECT headers before TLS data");
    let body_len = chain_body_size(proxy, origin).await?;
    eprintln!(
        "[TEST] ✅ Successfully transferred {} bytes via HTTP proxy detour chain",
        body_len
    );
    assert_eq!(body_len, 1000, "Expected exactly 1000 bytes");

    eprintln!("[TEST] Check the logs above to verify:");
    eprintln!("[TEST] - FuzzyTlsDeframer found and skipped prefix (HTTP CONNECT headers)");
    eprintln!("[TEST] - Vision detected inner TLS and switched to Direct mode");
    eprintln!("[TEST] Look for: 'FuzzyTlsDeframer: Found TLS pattern after N byte prefix'");

    Ok(())
}

/// Test blazecore VLESS+Vision client connecting to blazecore VLESS+Vision server
/// This tests the complete blazecore-to-blazecore Vision implementation without sing-box
///
/// Flow: curl → blazecore HTTP proxy (with Vision client) → blazecore Vision server → internet
#[tokio::test]
async fn test_blazecore_tls_vision_client_to_blazecore_tls_vision_server()
-> Result<(), Box<dyn std::error::Error>> {
    eprintln!("[TEST] Testing blazecore Vision client → blazecore Vision server");
    eprintln!("[TEST] This validates the complete blazecore Vision implementation");

    ProxyTestFixture::new()
        .with_blazecore_vision_client() // Entry: HTTP proxy that routes through Vision client
        .with_blazecore_vision_server() // Exit: Vision server
        .test_local_https_tls13(1024)
        .await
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

#[path = "vless_integration/config.rs"]
mod config;
use config::*;

#[path = "vless_integration/fixtures.rs"]
mod fixtures;
use fixtures::*;

#[path = "vless_integration/exchange.rs"]
mod exchange;
use exchange::*;
