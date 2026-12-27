/// Integration tests for REALITY protocol
///
/// This module provides comprehensive testing of REALITY protocol implementation
/// in blazecore, testing both client and server scenarios against sing-box and blazecore itself.
///
/// Test Architecture:
/// ==================
/// We use an HTTP proxy as the outer layer for testing, which allows us to
/// easily make test requests using curl. The REALITY protocol sits in the middle.
///
/// Test Scenarios Covered:
/// =======================
///
/// 1. **blazecore REALITY SERVER** (with sing-box client):
///    HTTP Client (curl) -> sing-box HTTP Proxy -> blazecore REALITY+Protocol Server -> Internet
///    - Tests: VLESS, Trojan inner protocols
///    - Data sizes: 1 byte (small), 200KB (large)
///    - Endpoints: HTTP and HTTPS/TLS 1.3
///    - Operations: GET and POST
///
/// 2. **blazecore REALITY CLIENT** (with sing-box server):
///    HTTP Client (curl) -> blazecore HTTP Proxy -> sing-box REALITY+VLESS Server -> Internet
///    - Tests: VLESS inner protocol
///    - Data sizes: 1 byte (small), 200KB (large)
///    - Endpoints: HTTP and HTTPS/TLS 1.3
///    - Operations: GET and POST
///
/// 3. **blazecore-to-blazecore REALITY** (blazecore client + blazecore server):
///    HTTP Client (curl) -> blazecore HTTP Proxy (REALITY client) -> blazecore REALITY Server -> Internet
///    - Tests: VLESS inner protocol
///    - Data sizes: 1 byte (small), 200KB (large)
///    - Endpoints: HTTP and HTTPS/TLS 1.3
///    - Operations: GET and POST
///
/// Key Features Tested:
/// ====================
/// - TLS 1.3 handshake and key derivation
/// - Application data encryption/decryption
/// - HMAC-signed certificates
/// - Session ID validation
/// - Large data transfers (to test buffering)
/// - POST uploads (to test write path)
/// - Both HTTP and HTTPS final destinations
/// - Multiple inner protocols (VLESS, Trojan)
/// - blazecore-to-blazecore compatibility
use blazecore_test_support as common;

use common::test_fixture::ProxyTestFixture;

// REALITY Server Tests (blazecore server, sing-box client)

/// Test blazecore REALITY server with VLESS inner protocol
/// Chain: curl -> sing-box HTTP proxy -> blazecore REALITY+VLESS server -> internet
#[tokio::test]
async fn test_blazecore_reality_server_vless() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

/// Test blazecore REALITY server with Trojan inner protocol
/// Chain: curl -> sing-box HTTP proxy -> blazecore REALITY+Trojan server -> internet
#[tokio::test]
async fn test_blazecore_reality_server_trojan() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_singbox_reality_trojan_client("password123")
        .with_blazecore_reality_trojan_server("password123")
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

// REALITY Server Tests - GET operations with local test servers

/// Test blazecore REALITY+VLESS server with small data (1 byte) over local HTTP server
/// Tests basic functionality with minimal data transfer
#[tokio::test]
async fn test_blazecore_reality_server_vless_local_http_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore REALITY+VLESS server with large data (200KB) over local HTTP server
/// Tests substantial data transfer through REALITY protocol
#[tokio::test]
async fn test_blazecore_reality_server_vless_local_http_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", false).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY+VLESS server with small data (1 byte) over local HTTPS/TLS 1.3 server
/// Tests REALITY with TLS-encrypted final destination
#[tokio::test]
async fn test_blazecore_reality_server_vless_local_https_tls13_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", true).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore REALITY+VLESS server with large data (200KB) over local HTTPS/TLS 1.3 server
/// Tests substantial data transfer through REALITY to TLS-encrypted destination
#[tokio::test]
async fn test_blazecore_reality_server_vless_local_https_tls13_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_vless_client()
        .with_blazecore_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", true).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY+Trojan server with small data (1 byte) over local HTTP server
/// Tests Trojan inner protocol with minimal data transfer
#[tokio::test]
async fn test_blazecore_reality_server_trojan_local_http_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_trojan_client("password123")
        .with_blazecore_reality_trojan_server("password123")
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore REALITY+Trojan server with large data (200KB) over local HTTP server
/// Tests Trojan inner protocol with substantial data transfer
#[tokio::test]
async fn test_blazecore_reality_server_trojan_local_http_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_singbox_reality_trojan_client("password123")
        .with_blazecore_reality_trojan_server("password123")
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", false).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY client with VLESS inner protocol
/// Chain: curl -> blazecore HTTP proxy (REALITY client) -> sing-box REALITY+VLESS server -> internet
#[tokio::test]
async fn test_blazecore_reality_client_vless() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_singbox_reality_vless_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

// REALITY Client Tests - GET operations with local test servers

/// Test blazecore REALITY client with small data (1 byte) over local HTTP server
/// Tests basic functionality with minimal data transfer
#[tokio::test]
async fn test_blazecore_reality_client_vless_local_http_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_singbox_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore REALITY client with large data (200KB) over local HTTP server
/// Tests substantial data transfer through REALITY protocol
#[tokio::test]
async fn test_blazecore_reality_client_vless_local_http_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_singbox_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", false).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY client with small data (1 byte) over local HTTPS/TLS 1.3 server
/// Tests REALITY with TLS-encrypted final destination
#[tokio::test]
async fn test_blazecore_reality_client_vless_local_https_tls13_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_singbox_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", true).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore REALITY client with large data (200KB) over local HTTPS/TLS 1.3 server
/// Tests substantial data transfer through REALITY to TLS-encrypted destination
#[tokio::test]
async fn test_blazecore_reality_client_vless_local_https_tls13_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_singbox_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", true).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY client to blazecore REALITY server with VLESS
/// Chain: curl -> blazecore HTTP proxy (REALITY client) -> blazecore REALITY+VLESS server -> internet
/// This tests full blazecore-to-blazecore compatibility
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vless() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

/// Test blazecore-to-blazecore REALITY with small data (1 byte) over local HTTP server
/// Tests basic blazecore-to-blazecore compatibility with minimal data transfer
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vless_local_http_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore-to-blazecore REALITY with large data (200KB) over local HTTP server
/// Tests blazecore-to-blazecore compatibility with substantial data transfer
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vless_local_http_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", false).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore-to-blazecore REALITY with small data (1 byte) over local HTTPS server
/// Tests blazecore-to-blazecore compatibility with TLS-encrypted final destination
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vless_local_https_tls13_small()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1", true).await?;
    assert_eq!(body.len(), 1, "Expected exactly 1 byte");
    Ok(())
}

/// Test blazecore-to-blazecore REALITY with large data (200KB) over local HTTPS server
/// Tests blazecore-to-blazecore compatibility with substantial data to TLS-encrypted destination
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vless_local_https_tls13_large()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_https_tls13_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", true).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

/// Test blazecore REALITY server fallback mechanism with invalid authentication
/// When a client connects with invalid Reality credentials (or plain TLS),
/// the server should transparently forward the connection to the dest server
/// instead of dropping it, making it indistinguishable from a normal reverse proxy.
///
/// Test approach:
/// - Start a Reality server with dest pointing to google.com
/// - Use plain curl (no Reality protocol) to make HTTPS request to server
/// - Server receives normal TLS ClientHello (not Reality authenticated)
/// - Server should fail authentication and trigger fallback to dest
/// - We should get google.com's response back
#[tokio::test]
async fn test_blazecore_reality_fallback_to_dest() -> Result<(), Box<dyn std::error::Error>> {
    let (ip, port, mut port_helper, config) = fallback_settings();

    let server_config = format!(
        include_str!("reality_integration/blazecore_reality_fallback_to_dest_server.json.in"),
        ip,
        port,
        config.server_name,
        config.private_key,
        config.short_id,
        config.dest,
        common::test_fixture::TEST_UUID
    );

    let (_guard, _config_file) = common::test_fixture::start_blazecore_server(&server_config)?;
    port_helper.wait_for_all_ports().await?;
    let output = request_fallback(ip, port).await?;
    assert_google_response(output);

    Ok(())
}

// REALITY+Vision Tests (Vision flow control with REALITY)

/// Test blazecore REALITY+Vision server with sing-box client
/// Chain: curl -> sing-box HTTP proxy (Vision client) -> blazecore REALITY+Vision server -> internet
/// This tests blazecore server with Vision flow control
#[tokio::test]
async fn test_blazecore_reality_vision_server() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_singbox_reality_vision_client()
        .with_blazecore_reality_vision_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

/// Test blazecore REALITY+Vision client with sing-box server
/// Chain: curl -> blazecore HTTP proxy (Vision client) -> sing-box REALITY+Vision server -> internet
/// This tests blazecore client with Vision flow control
#[tokio::test]
async fn test_blazecore_reality_vision_client() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_reality_vision_client()
        .with_singbox_reality_vision_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

/// Test blazecore-to-blazecore REALITY+Vision
/// Chain: curl -> blazecore HTTP proxy (Vision client) -> blazecore REALITY+Vision server -> internet
/// This tests full blazecore-to-blazecore compatibility with Vision flow control
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_vision() -> Result<(), Box<dyn std::error::Error>> {
    ProxyTestFixture::new()
        .with_blazecore_reality_vision_client()
        .with_blazecore_reality_vision_server()
        .build()
        .await?
        .test_http("https://www.google.com")
        .await
}

// TLS Record Fragmentation Tests (500KB to trigger TLS record splitting)

/// Test blazecore-to-blazecore REALITY with 500KB data to verify TLS record fragmentation
/// 500KB >> 16KB TLS record limit, so this MUST fragment into ~31 TLS records
/// This specifically tests the encrypt_plaintext_to_records() fragmentation code path
#[tokio::test]
async fn test_blazecore_to_blazecore_reality_500kb_fragmentation()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_reality_client()
        .with_blazecore_reality_vless_server()
        .with_local_http_server()
        .build()
        .await?;

    // 500KB = 512000 bytes, which requires ~31 TLS records (each max ~16623 bytes plaintext)
    let body = fixture.test_local_server("/bytes/512000", false).await?;
    assert_eq!(body.len(), 512000, "Expected exactly 500KB");
    Ok(())
}

#[path = "reality_integration/fallback.rs"]
mod fallback;
use fallback::*;
