/// Integration tests for VLESS VISION with DNS over TLS (DoT) requests
///
/// This test file specifically tests DoT requests to Cloudflare DNS (1.1.1.1:853)
/// to verify that VLESS VISION properly handles TLS-in-TLS connections.
///
/// DoT characteristics that make it a good test case:
/// - Uses port 853 (not 443)
/// - Binary DNS protocol over TLS
/// - Small request/response sizes
/// - Real-world use case for VISION protocol
///
/// Test Architecture:
/// ==================
/// Test client (raw TCP + TLS)
///   -> sing-box SOCKS5 proxy
///      -> blazecore VLESS+VISION Server
///         -> Cloudflare DNS (1.1.1.1:853)
use blazecore_test_support as common;

use common::test_fixture::{ProcessGuard, find_singbox_binary};

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::sleep;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

/// Create a DNS query for example.com A record in wire format
/// Returns the query packet (without length prefix)
fn create_dns_query() -> Vec<u8> {
    let mut query = dns_header();

    // Question: example.com
    query.push(7); // Length of "example"
    query.extend_from_slice(b"example");
    query.push(3); // Length of "com"
    query.extend_from_slice(b"com");
    query.push(0); // End of name

    // Type A (1) and Class IN (1)
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    query
}

fn dns_header() -> Vec<u8> {
    let mut query = Vec::new();

    // DNS Header (12 bytes)
    query.extend_from_slice(&[
        0x12, 0x34, // Transaction ID
        0x01, 0x00, // Flags: standard query, recursion desired
        0x00, 0x01, // Questions: 1
        0x00, 0x00, // Answer RRs: 0
        0x00, 0x00, // Authority RRs: 0
        0x00, 0x00, // Additional RRs: 0
    ]);
    query
}

/// Parse DNS response and extract answer count and first A record if present
fn parse_dns_response(response: &[u8]) -> Result<(u16, Option<std::net::Ipv4Addr>), String> {
    if response.len() < 12 {
        return Err(format!("Response too short: {} bytes", response.len()));
    }
    let count = u16::from_be_bytes([response[6], response[7]]);
    eprintln!("[DNS] Response has {count} answers");
    let address = if count > 0 {
        response[12..].windows(14).find_map(address_record)
    } else {
        None
    };
    Ok((count, address))
}

/// Connect to target through SOCKS5 proxy
async fn socks5_connect(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    eprintln!("[SOCKS5] Connecting to proxy at {}", proxy_addr);
    let mut stream = TcpStream::connect(proxy_addr).await?;
    greet_proxy(&mut stream).await?;
    send_connect(&mut stream, target_host, target_port).await?;

    // Read response
    let mut response = vec![0u8; 4];
    stream.read_exact(&mut response).await?;

    if response[1] != 0x00 {
        return Err(format!("SOCKS5 connect failed with code: {}", response[1]).into());
    }
    read_bound_address(&mut stream, response).await?;

    eprintln!("[SOCKS5] Connected to {}:{}", target_host, target_port);
    Ok(stream)
}

async fn greet_proxy(stream: &mut tokio::net::TcpStream) -> Result<(), Box<dyn std::error::Error>> {
    // SOCKS5 greeting
    stream.write_all(&[0x05, 0x01, 0x00]).await?; // Version 5, 1 method, no auth

    let mut response = [0u8; 2];
    stream.read_exact(&mut response).await?;

    if response[0] != 0x05 || response[1] != 0x00 {
        return Err(format!("SOCKS5 greeting failed: {:?}", response).into());
    }

    eprintln!("[SOCKS5] Greeting successful, sending connect request");
    Ok(())
}

async fn send_connect(
    stream: &mut tokio::net::TcpStream,
    target_host: &str,
    target_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    // SOCKS5 connect request
    let mut request = vec![0x05, 0x01, 0x00]; // Version, CONNECT, reserved

    // Address type: domain name
    request.push(0x03);
    request.push(target_host.len() as u8);
    request.extend_from_slice(target_host.as_bytes());
    request.extend_from_slice(&target_port.to_be_bytes());

    stream.write_all(&request).await?;
    Ok(())
}

async fn read_bound_address(
    stream: &mut tokio::net::TcpStream,
    response: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read remaining address and port (varying length)
    match response[3] {
        0x01 => {
            let mut addr = [0u8; 6];
            stream.read_exact(&mut addr).await?;
        }
        0x03 => {
            // Domain
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut addr = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut addr).await?;
        }
        0x04 => {
            let mut addr = [0u8; 18];
            stream.read_exact(&mut addr).await?;
        }
        _ => return Err("Unknown address type in SOCKS5 response".into()),
    }
    Ok(())
}

/// Test DNS over TLS to 1.1.1.1:853 directly (no proxy) to validate test code
#[tokio::test]
async fn test_dot_direct_no_proxy() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("[TEST] Testing DNS over TLS to 1.1.1.1:853 (direct connection, no proxy)");

    // Connect directly to 1.1.1.1:853
    let tcp_stream = TcpStream::connect("1.1.1.1:853").await?;
    eprintln!("[TEST] TCP connection established to 1.1.1.1:853");

    let (connector, domain) = dot_connector()?;

    eprintln!("[TEST] Starting TLS handshake...");
    let mut tls_stream = connector.connect(domain, tcp_stream).await?;
    eprintln!("[TEST] TLS handshake completed!");

    send_query(&mut tls_stream).await?;
    read_answer(&mut tls_stream).await?;
    eprintln!("[TEST] Successfully completed DNS over TLS request (direct, no proxy)");

    Ok(())
}

/// Test DNS over TLS to 1.1.1.1:853 through VISION
#[tokio::test]
async fn test_blazecore_vless_vision_dot_cloudflare() -> Result<(), Box<dyn std::error::Error>> {
    use common::test_servers::*;

    // Allocate random ports
    let mut port_helper = common::port_helper::PortHelper::new();
    let (vless_ip, vless_port) = port_helper.get_listener_port();
    let (socks_ip, socks_port) = port_helper.get_listener_port();
    eprintln!(
        "[TEST] Using ports: VLESS={}, SOCKS5={}",
        vless_port, socks_port
    );

    // Generate certificates for VLESS VISION
    let (vless_cert, vless_key) = generate_test_cert()?;

    let blazecore_config_path = dot_config(&vless_ip, vless_port, &vless_cert, &vless_key)?;
    let _blazecore_guard = dot_server(blazecore_config_path)?;
    let _singbox_guard = dot_peer(&socks_ip, socks_port, vless_ip, vless_port)?;
    port_helper.wait_for_all_ports().await?;
    sleep(Duration::from_millis(2000)).await;
    dot_through_socks(socks_ip, socks_port).await
}

fn dot_config(
    vless_ip: &str,
    vless_port: u16,
    vless_cert: &tempfile::TempPath,
    vless_key: &tempfile::TempPath,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    // blazecore VLESS+VISION server
    let blazecore_config = format!(
        include_str!("vless_doh_test/vless_vision_blazecore.json.in"),
        vless_ip,
        vless_port,
        serde_json::json!(AsRef::<Path>::as_ref(vless_cert)),
        serde_json::json!(AsRef::<Path>::as_ref(vless_key)),
        TEST_UUID
    );

    let blazecore_config_path = std::env::temp_dir().join("blazecore_vision_dot_test.json");
    std::fs::write(&blazecore_config_path, blazecore_config)?;
    Ok(blazecore_config_path)
}

fn dot_server(
    blazecore_config_path: std::path::PathBuf,
) -> Result<ProcessGuard, Box<dyn std::error::Error>> {
    // Start blazecore server
    eprintln!("[DEBUG] Starting blazecore VLESS+VISION server...");
    let blazecore_process = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg(blazecore_config_path.to_str().unwrap())
        .env("RUST_LOG", "debug")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let _blazecore_guard = ProcessGuard::new(blazecore_process, "blazecore".to_string());
    Ok(_blazecore_guard)
}

fn dot_peer(
    socks_ip: &str,
    socks_port: u16,
    vless_ip: String,
    vless_port: u16,
) -> Result<ProcessGuard, Box<dyn std::error::Error>> {
    // sing-box client configuration with SOCKS5 inbound through VLESS+VISION
    let singbox_config = format!(
        include_str!("vless_dot_test/blazecore_vless_vision_dot_cloudflare_singbox.json.in"),
        socks_ip, socks_port, vless_ip, vless_port, TEST_UUID
    );

    let singbox_config_path = std::env::temp_dir().join("singbox_vision_dot_test.json");
    std::fs::write(&singbox_config_path, singbox_config)?;

    // Start sing-box client
    let singbox_path = find_singbox_binary()?;
    eprintln!("[DEBUG] Starting sing-box client...");
    let singbox_process = Command::new(&singbox_path)
        .args(["run", "-c", singbox_config_path.to_str().unwrap()])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let _singbox_guard = ProcessGuard::new(singbox_process, "sing-box".to_string());
    Ok(_singbox_guard)
}

async fn dot_through_socks(
    socks_ip: String,
    socks_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    // Test: DNS over TLS to 1.1.1.1:853
    eprintln!("[TEST] Testing DNS over TLS to 1.1.1.1:853");

    // Connect through SOCKS5 proxy
    let tcp_stream =
        socks5_connect(&format!("{}:{}", socks_ip, socks_port), "1.1.1.1", 853).await?;

    eprintln!("[TEST] Attempting TLS handshake to 1.1.1.1:853...");
    let mut tls_stream = handshake_with_timeout(tcp_stream).await?;

    eprintln!("[TEST] TLS connection established, sending DNS query");

    send_query(&mut tls_stream).await?;
    read_answer(&mut tls_stream).await?;
    eprintln!("[TEST] Successfully completed DNS over TLS request through VISION");

    Ok(())
}

async fn handshake_with_timeout(
    tcp_stream: TcpStream,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Box<dyn std::error::Error>> {
    let (connector, domain) = dot_connector()?;
    tokio::time::timeout(
        Duration::from_secs(30),
        connector.connect(domain, tcp_stream),
    )
    .await
    .map_err(|_| "TLS handshake timed out after 30 seconds")?
    .map_err(|e| format!("TLS handshake failed: {e}").into())
}

fn dot_connector() -> common::TestResult<(
    tokio_rustls::TlsConnector,
    rustls::pki_types::ServerName<'static>,
)> {
    // Wrap in TLS with system root certificates
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    ));

    let domain = rustls::pki_types::ServerName::try_from("cloudflare-dns.com")
        .map_err(|_| "Invalid DNS name")?
        .to_owned();
    Ok((connector, domain))
}

async fn send_query(
    tls_stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
) -> std::io::Result<()> {
    // Create and send DNS query
    let query = create_dns_query();
    eprintln!("[DNS] Sending query ({} bytes)", query.len());

    // DNS over TLS uses 2-byte length prefix
    let len_prefix = (query.len() as u16).to_be_bytes();
    tls_stream.write_all(&len_prefix).await?;
    tls_stream.write_all(&query).await?;
    tls_stream.flush().await?;

    eprintln!("[DNS] Query sent, waiting for response");
    Ok(())
}

async fn read_answer(
    tls_stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read response length
    let mut len_buf = [0u8; 2];
    tls_stream.read_exact(&mut len_buf).await?;
    let response_len = u16::from_be_bytes(len_buf) as usize;

    eprintln!("[DNS] Response length: {} bytes", response_len);

    // Read response
    let mut response = vec![0u8; response_len];
    tls_stream.read_exact(&mut response).await?;

    eprintln!("[DNS] Received response ({} bytes)", response.len());
    assert_dns_answer(response)
}

fn assert_dns_answer(response: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    // Parse response
    let (answer_count, ip) = parse_dns_response(&response)?;

    assert!(answer_count > 0, "DNS response has no answers");

    if let Some(ip) = ip {
        eprintln!("[DNS] Resolved example.com to {}", ip);
    } else {
        eprintln!("[DNS] Got {} answers but couldn't parse IP", answer_count);
    }
    Ok(())
}

// A deliberately narrow scan for the first IN A answer.
fn address_record(record: &[u8]) -> Option<std::net::Ipv4Addr> {
    if record[..4] != [0, 1, 0, 1] || record[8..10] != [0, 4] {
        return None;
    }
    Some(std::net::Ipv4Addr::new(
        record[10], record[11], record[12], record[13],
    ))
}
