/// Integration tests for NaiveProxy protocol
///
/// Tests NaiveProxy server/client implementations
/// Tests interoperability with sing-box (when libcronet is available)
use blazecore_test_support as common;
use common::test_fixture::{NAIVE_TEST_HOST, ProxyTestFixture};
use futures::future::join_all;

// BlazeCore-to-BlazeCore Tests (NaiveProxy client -> NaiveProxy server)

#[tokio::test]
async fn test_blazecore_naiveproxy_to_naiveproxy() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1024", false).await?;
    assert_eq!(body.len(), 1024);
    Ok(())
}

#[tokio::test]
async fn test_blazecore_naiveproxy_large_transfer() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test larger transfer to exercise padding beyond first 8 frames
    let body = fixture.test_local_server("/bytes/65536", false).await?;
    assert_eq!(body.len(), 65536);
    Ok(())
}

// Sing-box Server Tests (blazecore as client, sing-box as server)

#[tokio::test]
async fn test_blazecore_naiveproxy_client_singbox_server() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_singbox_naive_server()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1024", false).await?;
    assert_eq!(body.len(), 1024);
    Ok(())
}

// Sing-box Client Tests (sing-box as client, blazecore as server)
// Note: These tests require libcronet which may not be available

#[tokio::test]
#[ignore = "Requires libcronet for sing-box naive client and sudo for CA installation"]
async fn test_singbox_naiveproxy_client_blazecore_server() -> Result<(), Box<dyn std::error::Error>>
{
    // sing-box naive client uses cronet which requires proper TLS cert verification
    // Use system CA version which installs our test CA (requires sudo)
    let fixture = ProxyTestFixture::new()
        .with_singbox_naive_client()
        .with_blazecore_naiveproxy_server_system_ca()
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/1024", false).await?;
    assert_eq!(body.len(), 1024);
    Ok(())
}

// Edge Case Size Tests

#[tokio::test]
async fn test_blazecore_naiveproxy_tiny_transfer() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test very small transfers (1 byte)
    let body = fixture.test_local_server("/bytes/1", false).await?;
    assert_eq!(body.len(), 1);
    Ok(())
}

#[tokio::test]
async fn test_blazecore_naiveproxy_boundary_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test boundary sizes around frame limits
    for size in [100, 255, 256, 1023, 1024, 1025, 4096, 16384] {
        let body = fixture
            .test_local_server(&format!("/bytes/{}", size), false)
            .await?;
        assert_eq!(body.len(), size, "Size mismatch for {}", size);
    }
    Ok(())
}

// Concurrent Connection Tests

#[tokio::test]
async fn test_blazecore_naiveproxy_concurrent_requests() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;
    concurrent_requests(fixture).await
}

async fn concurrent_requests(
    fixture: common::test_fixture::BuiltFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    // Create 5 concurrent requests
    // Pre-create paths so they live long enough for the futures
    let paths: Vec<String> = (0..5)
        .map(|i| format!("/bytes/{}", 1024 * (i + 1)))
        .collect();

    let futures: Vec<_> = paths
        .iter()
        .map(|path| fixture.test_local_server(path, false))
        .collect();

    let results = join_all(futures).await;

    for (i, result) in results.into_iter().enumerate() {
        let body = result?;
        let expected_size = 1024 * (i + 1);
        assert_eq!(body.len(), expected_size, "Size mismatch for request {}", i);
    }

    Ok(())
}

// Authentication Failure Tests

#[tokio::test]
async fn test_blazecore_naiveproxy_wrong_password() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client_with_params(
            "naiveuser",
            "wrongpassword",
            "test.naive.local",
        )
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;
    assert_authentication_failure(fixture).await
}

async fn assert_authentication_failure(
    fixture: common::test_fixture::BuiltFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    // Use raw curl to check for failure without panicking
    let ip = fixture.local_server_ip().ok_or("No local server IP")?;
    let port = fixture.local_server_port().ok_or("No local server port")?;
    let url = format!("http://{}:{}/bytes/1024", ip, port);
    let options = common::curl::CurlOptions::new()
        .proxy(format!(
            "http://{}:{}",
            fixture.entry_ip(),
            fixture.entry_port()
        ))
        .timeout(10);

    let output = common::curl::run_curl(&url, options).await?;

    // Should fail with non-zero exit code (authentication error causes connection failure)
    assert!(
        !output.status.success(),
        "Expected authentication failure but curl succeeded"
    );
    Ok(())
}

#[tokio::test]
async fn test_blazecore_naiveproxy_wrong_username() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client_with_params(
            "wronguser",
            "naivepass123",
            "test.naive.local",
        )
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;
    assert_authentication_failure(fixture).await
}

// IPv6 and Hostname Destination Tests

#[tokio::test]
async fn test_blazecore_naiveproxy_ipv6_destination() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server_ipv6()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/512", false).await?;
    assert_eq!(body, vec![b'X'; 512]);
    Ok(())
}

#[tokio::test]
async fn test_blazecore_naiveproxy_hostname_destination() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server_on_localhost()
        .build()
        .await?;

    let url = format!(
        "http://localhost:{}/bytes/512",
        fixture.local_server_port().unwrap()
    );
    let output = fixture
        .test_http_with_options(&url, common::curl::CurlOptions::new().timeout(10))
        .await?;
    assert!(output.status.success());
    assert_eq!(output.stdout, vec![b'X'; 512]);
    Ok(())
}

// HTTP/2 Multiplexing Verification
//
// NaiveProxy uses true HTTP/2 multiplexing on both client and server sides:
//
// **Client-side multiplexing (NaiveClientSession):**
// - Maintains a persistent H2 session to the NaiveProxy server
// - Clones the SendRequest handle for each new CONNECT request
// - Multiple concurrent requests share the same underlying TLS connection
// - Session is reused until the connection is closed
// - Verified by test_blazecore_naiveproxy_concurrent_requests and
//   test_blazecore_naiveproxy_rapid_sequential
//
// **Server-side multiplexing (NaiveServerSession):**
// - Accepts streams in a loop via connection.accept()
// - Spawns a handler task for each stream
// - Each stream operates independently with its own upstream connection
//
// The concurrent requests test verifies that multiple simultaneous requests
// complete successfully, which exercises the H2 stream creation and
// multiplexing on both client and server.

// Additional Edge Case Tests

/// Test that empty responses work correctly
#[tokio::test]
async fn test_blazecore_naiveproxy_empty_response() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test /bytes/0 which returns an empty body
    let local_ip = fixture.local_server_ip().unwrap();
    let local_port = fixture.local_server_port().unwrap();
    fixture
        .test_http(&format!("http://{}:{}/bytes/0", local_ip, local_port))
        .await
}

/// Test rapid sequential requests to verify connection reuse
#[tokio::test]
async fn test_blazecore_naiveproxy_rapid_sequential() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    let local_ip = fixture.local_server_ip().unwrap();
    let local_port = fixture.local_server_port().unwrap();
    let url = format!("http://{}:{}/bytes/100", local_ip, local_port);

    // Make 10 rapid sequential requests
    for _ in 0..10 {
        fixture.test_http(&url).await?;
    }

    Ok(())
}

/// Test very large transfer to stress test the proxy
#[tokio::test]
async fn test_blazecore_naiveproxy_very_large_transfer() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server()
        .with_local_http_server()
        .build()
        .await?;

    // Test with 5MB transfer
    let local_ip = fixture.local_server_ip().unwrap();
    let local_port = fixture.local_server_port().unwrap();
    fixture
        .test_http(&format!("http://{}:{}/bytes/5242880", local_ip, local_port))
        .await
}

// Fallback/Probe Resistance Tests

/// Test fallback to static file serving
#[tokio::test]
async fn test_blazecore_naiveproxy_fallback_static_files() -> Result<(), Box<dyn std::error::Error>>
{
    let temp_dir = static_files()?;
    let fixture = fallback_server(temp_dir.path().to_str().unwrap()).await?;
    for (path, expected) in [
        ("", Some("Hello from fallback")),
        ("test.txt", Some("Test file content")),
        ("subdir/nested.txt", Some("Nested file")),
        ("nonexistent.txt", None),
        ("subdir/../../../etc/passwd", None),
    ] {
        check_file(&fixture, path, expected).await?;
    }
    Ok(())
}

/// Test that valid proxy requests still work when fallback is configured
#[tokio::test]
async fn test_blazecore_naiveproxy_with_fallback_proxy_still_works()
-> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = fallback_directory()?;
    let fallback_path = temp_dir.path().to_str().unwrap();
    let fixture = proxy_with_fallback(fallback_path).await?;

    // Test: Normal proxy request should work (authenticated CONNECT)
    let body = fixture.test_local_server("/bytes/1024", false).await?;
    assert_eq!(body.len(), 1024, "Expected 1024 bytes through proxy");

    Ok(())
}

async fn proxy_with_fallback(
    fallback_path: &str,
) -> Result<common::test_fixture::BuiltFixture, Box<dyn std::error::Error>> {
    // Build fixture with both fallback and local server
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_client()
        .with_blazecore_naiveproxy_server_with_fallback(
            "naiveuser",
            "naivepass123",
            NAIVE_TEST_HOST,
            fallback_path,
        )
        .with_local_http_server()
        .build()
        .await?;
    Ok(fixture)
}

// Probe Resistance Tests
// These tests verify that the server behaves like a normal HTTPS server
// when accessed by non-NaiveProxy clients (browsers, censors, etc.)

/// Test HTTP/1.1 probe resistance - CONNECT should return 400, not reveal proxy
#[tokio::test]
async fn test_naiveproxy_probe_resistance_http11_connect() -> Result<(), Box<dyn std::error::Error>>
{
    probe("1.1", "CONNECT", 400).await
}

/// Test HTTP/1.1 probe resistance - POST should return 400
#[tokio::test]
async fn test_naiveproxy_probe_resistance_http11_post() -> Result<(), Box<dyn std::error::Error>> {
    probe("1.1", "POST", 400).await
}

/// Test HTTP/1.1 probe resistance - OPTIONS should return 200 OK
#[tokio::test]
async fn test_naiveproxy_probe_resistance_http11_options() -> Result<(), Box<dyn std::error::Error>>
{
    probe("1.1", "OPTIONS", 200).await
}

/// Test HTTP/2 probe resistance - POST should return 400
#[tokio::test]
async fn test_naiveproxy_probe_resistance_http2_post() -> Result<(), Box<dyn std::error::Error>> {
    probe("2", "POST", 400).await
}

/// Test HTTP/2 probe resistance - OPTIONS should return 200 OK
#[tokio::test]
async fn test_naiveproxy_probe_resistance_http2_options() -> Result<(), Box<dyn std::error::Error>>
{
    probe("2", "OPTIONS", 200).await
}

/// Test no fallback path configured - GET should return 401 Unauthorized
#[tokio::test]
async fn test_naiveproxy_no_fallback_returns_401() -> Result<(), Box<dyn std::error::Error>> {
    // Server without fallback path
    let fixture = ProxyTestFixture::new()
        .with_blazecore_naiveproxy_server()
        .build()
        .await?;
    check_challenge(fixture).await
}

/// Test HEAD returns headers but no body
#[tokio::test]
async fn test_naiveproxy_head_request() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    use tempfile::tempdir;

    let temp_dir = tempdir()?;
    let content = b"This is test content for HEAD request";
    fs::write(temp_dir.path().join("test.txt"), content)?;
    let fallback_path = temp_dir.path().to_str().unwrap();
    let fixture = fallback_server(fallback_path).await?;
    check_head(&fixture, content).await
}

#[path = "naiveproxy_integration/fallback.rs"]
mod fallback;
use fallback::*;
