/// Integration tests for VLESS VISION with DNS over HTTPS (DoH) requests
///
/// This test file specifically tests DoH requests to Cloudflare DNS (1.1.1.1)
/// to catch issues that may not be caught by simple HTTPS payload tests.
///
/// DoH characteristics that make it a good test case:
/// - Small request/response sizes (typically < 512 bytes)
/// - Uses application/dns-message content type
/// - Often uses HTTP/2
/// - Real-world use case for VISION protocol
///
/// Test Architecture:
/// ==================
/// sing-box client (DoH request)
///   -> blazecore VLESS+VISION Server
///      -> Cloudflare DNS (1.1.1.1 or cloudflare-dns.com)
use blazecore_test_support as common;

use common::test_fixture::{ProcessGuard, find_singbox_binary};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::time::sleep;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

/// Test DoH request to cloudflare-dns.com through VISION
///
/// This test uses sing-box as a client to make a DoH request through
/// a blazecore VLESS+VISION server to Cloudflare's DNS over HTTPS endpoint.
#[tokio::test]
async fn test_blazecore_vless_vision_doh_cloudflare() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let (vless_ip, vless_port) = port_helper.get_listener_port();
    let (http_ip, http_port) = port_helper.get_listener_port();
    eprintln!("[TEST] Using ports: VLESS={vless_port}, HTTP={http_port}");

    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;

    let blazecore_config_path = cloudflare_config(&vless_ip, vless_port, &vless_cert, &vless_key)?;
    let _blazecore_guard = cloudflare_server(blazecore_config_path)?;
    let _singbox_guard = cloudflare_peer(&http_ip, http_port, vless_ip, vless_port)?;
    port_helper.wait_for_all_ports().await?;
    sleep(Duration::from_millis(2000)).await;
    let output = fetch_cloudflare(http_ip, http_port).await?;
    check_cloudflare_status(&output);
    check_cloudflare_json(output);

    Ok(())
}

fn cloudflare_config(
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

    let blazecore_config_path = std::env::temp_dir().join("blazecore_vision_doh_test.json");
    std::fs::write(&blazecore_config_path, blazecore_config)?;
    Ok(blazecore_config_path)
}

fn cloudflare_server(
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

fn cloudflare_peer(
    http_ip: &str,
    http_port: u16,
    vless_ip: String,
    vless_port: u16,
) -> Result<ProcessGuard, Box<dyn std::error::Error>> {
    // sing-box client configuration with DoH outbound through VLESS+VISION
    let singbox_config = format!(
        include_str!("vless_doh_test/vless_vision_singbox.json.in"),
        http_ip, http_port, vless_ip, vless_port, TEST_UUID
    );

    let singbox_config_path = std::env::temp_dir().join("singbox_vision_doh_test.json");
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

async fn fetch_cloudflare(
    http_ip: String,
    http_port: u16,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    // Test 1: DoH request to cloudflare-dns.com (JSON format)
    eprintln!("[TEST] Testing DoH request to cloudflare-dns.com (JSON format)");
    let doh_url = "https://cloudflare-dns.com/dns-query?name=example.com&type=A";
    let output = common::curl::run_curl(
        doh_url,
        common::curl::CurlOptions::new()
            .proxy(format!("http://{}:{}", http_ip, http_port))
            .header("accept", "application/dns-json")
            .timeout(30),
    )
    .await?;
    Ok(output)
}

fn check_cloudflare_status(output: &std::process::Output) {
    eprintln!(
        "[TEST] DoH request completed with status: {:?}",
        output.status.code()
    );
    eprintln!("[TEST] Response body length: {} bytes", output.stdout.len());
    eprintln!(
        "[TEST] Response (first 200 chars): {}",
        String::from_utf8_lossy(&output.stdout[..std::cmp::min(200, output.stdout.len())])
    );

    if !output.status.success() {
        eprintln!("[TEST] stderr: {}", String::from_utf8_lossy(&output.stderr));
    }

    assert!(
        output.status.success(),
        "DoH request failed with exit code: {:?}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check_cloudflare_json(output: std::process::Output) {
    // Verify we got a JSON response
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Answer")
            || response_text.contains("\"Status\"")
            || response_text.contains("\"Question\""),
        "DoH response doesn't look like valid DNS JSON response: {}",
        response_text
    );

    eprintln!("[TEST] Successfully completed DoH request through VISION");
}

/// Test DoH request to 1.1.1.1 through VISION
///
/// This test uses the IP address directly instead of hostname,
/// which may trigger different code paths.
#[tokio::test]
async fn test_blazecore_vless_vision_doh_1_1_1_1() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let (vless_ip, vless_port) = port_helper.get_listener_port();
    let (http_ip, http_port) = port_helper.get_listener_port();
    eprintln!("[TEST] Using ports: VLESS={vless_port}, HTTP={http_port}");

    let (vless_cert, vless_key) = common::test_servers::generate_test_cert()?;

    let blazecore_config_path = direct_ip_config(&vless_ip, vless_port, &vless_cert, &vless_key)?;
    let _blazecore_guard = direct_ip_server(blazecore_config_path)?;
    let _singbox_guard = direct_ip_peer(&http_ip, http_port, vless_ip, vless_port)?;
    port_helper.wait_for_all_ports().await?;
    sleep(Duration::from_millis(2000)).await;
    let output = fetch_direct_ip(http_ip, http_port).await?;
    check_direct_ip_status(&output);
    check_direct_ip_json(output);

    Ok(())
}

fn direct_ip_config(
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

    let blazecore_config_path = std::env::temp_dir().join("blazecore_vision_doh_1111_test.json");
    std::fs::write(&blazecore_config_path, blazecore_config)?;
    Ok(blazecore_config_path)
}

fn direct_ip_server(
    blazecore_config_path: std::path::PathBuf,
) -> Result<ProcessGuard, Box<dyn std::error::Error>> {
    // Start blazecore server
    eprintln!("[DEBUG] Starting blazecore VLESS+VISION server...");
    let blazecore_process = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg(blazecore_config_path.to_str().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let _blazecore_guard = ProcessGuard::new(blazecore_process, "blazecore".to_string());
    Ok(_blazecore_guard)
}

fn direct_ip_peer(
    http_ip: &str,
    http_port: u16,
    vless_ip: String,
    vless_port: u16,
) -> Result<ProcessGuard, Box<dyn std::error::Error>> {
    // sing-box client configuration with DoH outbound through VLESS+VISION
    let singbox_config = format!(
        include_str!("vless_doh_test/vless_vision_singbox.json.in"),
        http_ip, http_port, vless_ip, vless_port, TEST_UUID
    );

    let singbox_config_path = std::env::temp_dir().join("singbox_vision_doh_1111_test.json");
    std::fs::write(&singbox_config_path, singbox_config)?;

    // Start sing-box client
    let singbox_path = find_singbox_binary()?;
    eprintln!("[DEBUG] Starting sing-box client...");
    let singbox_process = Command::new(&singbox_path)
        .args(["run", "-c", singbox_config_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let _singbox_guard = ProcessGuard::new(singbox_process, "sing-box".to_string());
    Ok(_singbox_guard)
}

async fn fetch_direct_ip(
    http_ip: String,
    http_port: u16,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    // Test: DoH request to 1.1.1.1 directly (JSON format)
    eprintln!("[TEST] Testing DoH request to 1.1.1.1 (JSON format)");
    let doh_url = "https://1.1.1.1/dns-query?name=example.com&type=A";
    let output = common::curl::run_curl(
        doh_url,
        common::curl::CurlOptions::new()
            .proxy(format!("http://{}:{}", http_ip, http_port))
            .header("accept", "application/dns-json")
            .timeout(30),
    )
    .await?;
    Ok(output)
}

fn check_direct_ip_status(output: &std::process::Output) {
    eprintln!(
        "[TEST] DoH request completed with status: {:?}",
        output.status.code()
    );
    eprintln!("[TEST] Response body length: {} bytes", output.stdout.len());
    eprintln!(
        "[TEST] Response (first 200 chars): {}",
        String::from_utf8_lossy(&output.stdout[..std::cmp::min(200, output.stdout.len())])
    );

    if !output.status.success() {
        eprintln!("[TEST] stderr: {}", String::from_utf8_lossy(&output.stderr));
    }

    assert!(
        output.status.success(),
        "DoH request to 1.1.1.1 failed with exit code: {:?}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check_direct_ip_json(output: std::process::Output) {
    // Verify we got a JSON response
    let response_text = String::from_utf8_lossy(&output.stdout);
    assert!(
        response_text.contains("Answer") || response_text.contains("\"Status\""),
        "DoH response doesn't look like valid DNS JSON response: {}",
        response_text
    );

    eprintln!("[TEST] Successfully completed DoH request to 1.1.1.1 through VISION");
}
