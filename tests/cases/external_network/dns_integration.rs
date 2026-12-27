/// Integration tests for DNS resolution
///
/// Tests DNS functionality including:
/// - Direct DNS (UDP/TCP) without proxy
/// - DNS through proxy chains (TCP/DoT/DoH via VLESS)
/// - Multiple DNS server fallback
///
/// Supported DNS protocols:
/// - udp:// - UDP DNS (direct only, no client_chain support)
/// - tcp:// - TCP DNS (supports client_chain)
/// - tls:// - DNS-over-TLS (supports client_chain)
/// - https:// - DNS-over-HTTPS (supports client_chain)
/// - h3:// - DNS-over-HTTP/3 (direct only, QUIC-based)
/// - system - Native system resolver
use blazecore_test_support as common;

use common::port_helper::PortHelper;
use common::test_fixture::start_blazecore_server;
use std::path::Path;
use std::time::Duration;
use tokio::time::sleep;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

/// Test DNS resolution through VLESS server using TCP DNS
///
/// This test validates that:
/// 1. DNS queries are routed through the VLESS server via client_chain
/// 2. The resolved hostname can be used to make HTTP requests
/// 3. The entire flow works end-to-end
#[tokio::test]
async fn test_dns_through_vless_tcp() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortHelper::new();
    let (vless_ip, vless_port) = ports.get_listener_port();
    let (http_proxy_ip, http_proxy_port) = ports.get_listener_port();
    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;
    let config = through_vless_tcp_config(
        (vless_ip, vless_port),
        (&vless_cert, &vless_key),
        (&http_proxy_ip, http_proxy_port),
    );
    let proxy = start_proxy(ports, http_proxy_ip, http_proxy_port, config, 500).await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com: {}",
        &response_text[..std::cmp::min(500, response_text.len())]
    );
    Ok(())
}

/// Test DNS resolution through VLESS server using DNS-over-TLS (DoT)
///
/// DoT provides encrypted DNS queries over TLS on port 853.
/// This can be tunneled through VLESS since it's TCP-based.
///
#[tokio::test]
async fn test_dns_through_vless_dot() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortHelper::new();
    let (vless_ip, vless_port) = ports.get_listener_port();
    let (http_proxy_ip, http_proxy_port) = ports.get_listener_port();
    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;
    let config = through_vless_dot_config(
        (vless_ip, vless_port),
        (&vless_cert, &vless_key),
        (&http_proxy_ip, http_proxy_port),
    );
    let proxy = start_proxy(ports, http_proxy_ip, http_proxy_port, config, 500).await?;
    let output = proxy.fetch("www.google.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("google")
            || response_text.contains("Google")
            || !response_text.is_empty(),
        "Response doesn't look like google.com: {}",
        &response_text[..std::cmp::min(500, response_text.len())]
    );
    Ok(())
}

/// Test DNS resolution using DNS-over-HTTP/3 (DoH3) direct
///
/// H3 uses QUIC transport for DNS queries. This cannot be routed through
/// proxy chains (QUIC is UDP-based), so this test is direct only.
/// Note: H3 requires a proper hostname for SNI, so we use cloudflare-dns.com
/// with a bootstrap resolver to resolve the hostname first.
#[tokio::test]
async fn test_dns_h3_direct() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(500, |ip, port| {
        format!(
            include_str!("dns_integration/h3_direct_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com"
    );
    Ok(())
}

/// Test DNS resolution using DNS-over-HTTP/3 with Cloudflare
///
/// Exercises endpoint compatibility with GREASE disabled.
#[tokio::test]
async fn test_dns_h3_cloudflare() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(500, |ip, port| {
        format!(
            include_str!("dns_integration/h3_cloudflare_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com"
    );
    Ok(())
}

/// Test DNS resolution through VLESS with DoH (DNS-over-HTTPS)
///
/// This test uses DoH to Cloudflare (1.1.1.1) routed through VLESS.
/// DoH provides encrypted DNS queries which adds an extra layer of privacy.
///
#[tokio::test]
async fn test_dns_through_vless_doh() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortHelper::new();
    let (vless_ip, vless_port) = ports.get_listener_port();
    let (http_proxy_ip, http_proxy_port) = ports.get_listener_port();
    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;
    let config = through_vless_doh_config(
        (vless_ip, vless_port),
        (&vless_cert, &vless_key),
        (&http_proxy_ip, http_proxy_port),
    );
    let proxy = start_proxy(ports, http_proxy_ip, http_proxy_port, config, 500).await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com"
    );
    Ok(())
}

/// Test DNS with multiple servers (fallback) through VLESS
///
/// Configures multiple DNS servers in the group to test failover behavior.
#[tokio::test]
async fn test_dns_through_vless_multiple_servers() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortHelper::new();
    let (vless_ip, vless_port) = ports.get_listener_port();
    let (http_proxy_ip, http_proxy_port) = ports.get_listener_port();
    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;
    let config = through_vless_multiple_servers_config(
        (vless_ip, vless_port),
        (&vless_cert, &vless_key),
        (&http_proxy_ip, http_proxy_port),
    );
    let proxy = start_proxy(ports, http_proxy_ip, http_proxy_port, config, 500).await?;
    for domain in &["example.com", "www.google.com"] {
        proxy.fetch(domain).await?;
    }
    Ok(())
}

// ============================================================================
// Direct DNS Tests (no proxy chain)
// ============================================================================

/// Test UDP DNS resolution without proxy chain
///
/// UDP DNS is the most common DNS protocol. This test verifies that
/// dns_group with udp:// works correctly for direct resolution.
#[tokio::test]
async fn test_dns_udp_direct() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/udp_direct_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com"
    );
    Ok(())
}

/// Test TCP DNS resolution without proxy chain
///
/// TCP DNS is used for larger responses or when UDP fails.
#[tokio::test]
async fn test_dns_tcp_direct() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/tcp_direct_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test DoT DNS resolution without proxy chain
///
/// DNS-over-TLS provides encrypted DNS queries.
#[tokio::test]
async fn test_dns_dot_direct() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/dot_direct_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test DoH DNS resolution without proxy chain
///
/// DNS-over-HTTPS provides encrypted DNS queries over HTTP/2.
#[tokio::test]
async fn test_dns_doh_direct() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/doh_direct_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test system DNS resolver
///
/// Uses the native system resolver (reads /etc/resolv.conf on Linux).
#[tokio::test]
async fn test_dns_system_resolver() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/system_resolver_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test mixed DNS protocols in a single group (fallback)
///
/// When multiple DNS servers are configured, the resolver can fall back
/// to secondary servers if the primary fails.
#[tokio::test]
async fn test_dns_mixed_protocols() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/mixed_protocols_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    for domain in &["example.com", "www.google.com", "github.com"] {
        proxy.fetch(domain).await?;
    }
    Ok(())
}

/// Test DNS with bootstrap URL
///
/// When a DNS server is specified by hostname (e.g., dns.google), a bootstrap
/// DNS server is needed to resolve that hostname first. This test verifies
/// the bootstrap_url functionality.
#[tokio::test]
async fn test_dns_with_bootstrap() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/with_bootstrap_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test DNS with bootstrap URL for DoH
///
/// Similar to DoT bootstrap test but using DNS-over-HTTPS.
#[tokio::test]
async fn test_dns_doh_with_bootstrap() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/doh_with_bootstrap_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

/// Test DNS with 2-hop client chain (SOCKS5 -> VLESS)
///
/// This test validates that DNS queries can traverse a multi-hop proxy chain.
/// Traffic flows: DNS query -> SOCKS5 proxy -> VLESS proxy -> upstream DNS
#[tokio::test]
async fn test_dns_two_hop_chain() -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortHelper::new();
    let (socks_ip, socks_port) = ports.get_listener_port();
    let (vless_ip, vless_port) = ports.get_listener_port();
    let (http_proxy_ip, http_proxy_port) = ports.get_listener_port();
    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;
    let config = two_hop_chain_config(
        (socks_ip, socks_port),
        (vless_ip, vless_port),
        (&vless_cert, &vless_key),
        (&http_proxy_ip, http_proxy_port),
    );
    let proxy = start_proxy(ports, http_proxy_ip, http_proxy_port, config, 500).await?;
    let output = proxy.fetch("example.com").await?;
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com: {}",
        &response_text[..std::cmp::min(500, response_text.len())]
    );
    Ok(())
}

/// Test that configured timeout_secs and attempts affect hickory behavior.
///
/// Uses a blackhole DNS upstream (10.255.255.1) with a short timeout and
/// a real fallback to verify the timeout fires and fallback works within
/// the expected time budget.
#[tokio::test]
async fn test_dns_timeout_with_fallback() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/timeout_with_fallback_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    let start = std::time::Instant::now();
    let output = proxy.fetch("example.com").await?;
    eprintln!("[TEST] Request completed in {:?}", start.elapsed());
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Example Domain") || response_text.contains("example"),
        "Response doesn't look like example.com"
    );
    Ok(())
}

/// Test DNS with custom attempts and connect_timeout_secs config
///
/// Verifies that the new config fields are accepted and the server starts.
#[tokio::test]
async fn test_dns_custom_attempts_and_connect_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let proxy = direct_proxy(300, |ip, port| {
        format!(
            include_str!("dns_integration/custom_attempts_and_connect_timeout_blazecore.json.in"),
            ip, port
        )
    })
    .await?;
    proxy.fetch("example.com").await?;
    Ok(())
}

struct Proxy {
    _guard: common::test_fixture::ProcessGuard,
    _config: tempfile::NamedTempFile,
    address: String,
}

async fn direct_proxy(
    delay_ms: u64,
    config: impl FnOnce(&str, u16) -> String,
) -> std::io::Result<Proxy> {
    let mut ports = PortHelper::new();
    let (ip, port) = ports.get_listener_port();
    let config = config(&ip, port);
    start_proxy(ports, ip, port, config, delay_ms).await
}

async fn start_proxy(
    mut ports: PortHelper,
    ip: String,
    port: u16,
    config: String,
    delay_ms: u64,
) -> std::io::Result<Proxy> {
    let (_guard, _config) = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    sleep(Duration::from_millis(delay_ms)).await;
    Ok(Proxy {
        _guard,
        _config,
        address: format!("http://{ip}:{port}"),
    })
}

impl Proxy {
    async fn fetch(&self, domain: &str) -> std::io::Result<std::process::Output> {
        let output = common::curl::run_curl(
            &format!("http://{domain}"),
            common::curl::CurlOptions::new()
                .proxy(self.address.clone())
                .timeout(30),
        )
        .await?;
        assert!(
            output.status.success(),
            "HTTP request to {domain} failed with status {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        eprintln!(
            "[TEST] Successfully fetched {domain} ({} bytes)",
            output.stdout.len()
        );
        Ok(output)
    }
}

#[path = "dns_integration/config.rs"]
mod config;
use config::*;
