/// Integration tests for VMess XUDP (UDP-over-TCP) protocol
///
/// Test Architecture:
/// ==================
/// VMess XUDP allows UDP traffic to be multiplexed over a single TCP connection.
/// This is command 0x03 (MUX) in the VMess protocol.
///
/// Test Scenario:
/// ==============
/// Test Client (manual VMess UDP encoding)
///   -> sing-box VMess inbound
///      -> blazecore VMess+XUDP Server
///         -> UDP Echo Server (modifies packets)
///
use blazecore_test_support as common;

use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server;

use std::time::Duration;
use tokio::net::UdpSocket;

const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

/// Test UDP through VMess XUDP using sing-box as client
#[tokio::test]
async fn test_blazecore_vmess_xudp_udp_echo() -> Result<(), Box<dyn std::error::Error>> {
    // Allocate random ports
    let mut port_helper = common::port_helper::PortHelper::new();
    let (core_ip, core_port) = port_helper.get_listener_port();
    let (peer_ip, peer_port) = port_helper.get_listener_port();
    let (udp_echo_ip, udp_echo_port) = port_helper.get_port();
    log_ports(core_port, peer_port, udp_echo_port);

    let _echo_server = start_udp_echo_server(&udp_echo_ip, udp_echo_port).await?;
    let blazecore_config = core_config(&core_ip, core_port);
    let singbox_config = peer_config(&core_ip, core_port, &peer_ip, peer_port);

    // Start blazecore VMess server
    let (_blazecore_guard, _blazecore_config_file) = start_blazecore_server(&blazecore_config)?;

    // Start sing-box proxy
    let (_singbox_guard, _singbox_config_file) = start_singbox_server(&singbox_config)?;

    // Wait for both servers to be ready
    port_helper.wait_for_all_ports().await?;
    exchange(peer_ip, peer_port, udp_echo_ip, udp_echo_port).await
}

fn log_ports(core_port: u16, peer_port: u16, udp_echo_port: u16) {
    // UDP server - don't track for TCP readiness check

    eprintln!(
        "[TEST] Using ports: blazecore VMess={}, sing-box SOCKS={}, UDP Echo={}",
        core_port, peer_port, udp_echo_port
    );
}

async fn exchange(
    peer_ip: String,
    peer_port: u16,
    udp_echo_ip: String,
    udp_echo_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    // Use netcat through sing-box SOCKS5 proxy to send UDP packet
    eprintln!("[TEST] Sending UDP packet through SOCKS5 proxy...");
    let test_message = b"Hello, VMess XUDP!";
    let (_control, udp_relay_port) = open_relay(&peer_ip, peer_port).await?;

    // Create UDP socket for sending
    let udp_client = UdpSocket::bind(format!("{}:0", peer_ip)).await?;
    let udp_packet = encode_packet(&udp_echo_ip, udp_echo_port, test_message);
    send_packet(
        &udp_client,
        &udp_packet,
        &peer_ip,
        udp_relay_port,
        test_message,
    )
    .await?;
    receive_packet(udp_client).await
}

fn core_config(blazecore_vmess_ip: &str, blazecore_vmess_port: u16) -> String {
    // blazecore VMess server with XUDP enabled
    format!(
        include_str!("vmess_xudp_integration/blazecore_vmess_xudp_udp_echo_blazecore.json.in"),
        blazecore_vmess_ip, blazecore_vmess_port, TEST_UUID
    )
}

fn peer_config(
    blazecore_vmess_ip: &str,
    blazecore_vmess_port: u16,
    singbox_socks_ip: &str,
    singbox_socks_port: u16,
) -> String {
    // sing-box with SOCKS5 inbound -> VMess outbound with xudp
    format!(
        include_str!("vmess_xudp_integration/blazecore_vmess_xudp_udp_echo_singbox.json.in"),
        singbox_socks_ip, singbox_socks_port, blazecore_vmess_ip, blazecore_vmess_port, TEST_UUID
    )
}

async fn open_relay(
    singbox_socks_ip: &str,
    singbox_socks_port: u16,
) -> common::TestResult<(tokio::net::TcpStream, u16)> {
    // Create a test using SOCKS5 UDP associate
    // For simplicity, we'll use a Rust SOCKS5 client
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut socks_stream =
        TcpStream::connect(format!("{}:{}", singbox_socks_ip, singbox_socks_port)).await?;

    // SOCKS5 handshake
    // Send: VER(5) NMETHODS(1) METHODS(0=no auth)
    socks_stream.write_all(&[5, 1, 0]).await?;

    // Receive: VER(5) METHOD(0)
    let mut response = [0u8; 2];
    socks_stream.read_exact(&mut response).await?;
    assert_eq!(response, [5, 0], "SOCKS5 handshake failed");
    let udp_relay_port = request_relay(&mut socks_stream).await?;
    Ok((socks_stream, udp_relay_port))
}

async fn request_relay(socks_stream: &mut tokio::net::TcpStream) -> std::io::Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Send UDP ASSOCIATE request
    // VER(5) CMD(3=UDP ASSOCIATE) RSV(0) ATYP(1=IPv4) DST.ADDR(0.0.0.0) DST.PORT(0)
    socks_stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;

    // Receive response
    let mut udp_response = [0u8; 10];
    socks_stream.read_exact(&mut udp_response).await?;
    assert_eq!(udp_response[0], 5, "SOCKS5 version mismatch");
    assert_eq!(udp_response[1], 0, "UDP ASSOCIATE failed");

    // Extract UDP relay address and port
    let udp_relay_port = u16::from_be_bytes([udp_response[8], udp_response[9]]);
    eprintln!("[TEST] UDP relay port: {}", udp_relay_port);
    Ok(udp_relay_port)
}

fn encode_packet(udp_echo_ip: &str, udp_echo_port: u16, test_message: &[u8]) -> Vec<u8> {
    // Build SOCKS5 UDP packet
    // RSV(2 bytes=0) FRAG(1 byte=0) ATYP(1) DST.ADDR DST.PORT DATA
    let mut udp_packet = Vec::new();
    udp_packet.extend_from_slice(&[0, 0, 0]); // RSV + FRAG
    udp_packet.push(1); // ATYP = IPv4
    // Parse udp_echo_ip into 4 octets
    let udp_echo_ip_parts: Vec<u8> = udp_echo_ip.split('.').map(|s| s.parse().unwrap()).collect();
    udp_packet.extend_from_slice(&udp_echo_ip_parts); // IP address
    udp_packet.extend_from_slice(&udp_echo_port.to_be_bytes()); // port
    udp_packet.extend_from_slice(test_message);
    udp_packet
}

async fn send_packet(
    udp_client: &tokio::net::UdpSocket,
    udp_packet: &[u8],
    singbox_socks_ip: &str,
    udp_relay_port: u16,
    test_message: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    // data

    eprintln!(
        "[TEST] Sending UDP packet: {:?}",
        std::str::from_utf8(test_message)
    );
    udp_client
        .send_to(
            udp_packet,
            format!("{}:{}", singbox_socks_ip, udp_relay_port),
        )
        .await?;
    Ok(())
}

async fn receive_packet(
    udp_client: tokio::net::UdpSocket,
) -> Result<(), Box<dyn std::error::Error>> {
    // Wait for response
    eprintln!("[TEST] Waiting for UDP echo response...");
    let mut recv_buf = vec![0u8; 65536];

    let read_result =
        tokio::time::timeout(Duration::from_secs(5), udp_client.recv_from(&mut recv_buf)).await;

    match read_result {
        Ok(Ok((n, _addr))) => check_packet(&recv_buf, n),
        Ok(Err(e)) => Err(format!("UDP receive error: {}", e).into()),
        Err(_) => Err("Timeout waiting for UDP response".into()),
    }
}

fn check_packet(recv_buf: &[u8], n: usize) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("[TEST] Received {} bytes", n);

    // Parse SOCKS5 UDP response header
    // RSV(2) FRAG(1) ATYP(1) SRC.ADDR SRC.PORT DATA
    if n < 10 {
        return Err("Response too short for SOCKS5 UDP header".into());
    }

    // Skip header (RSV + FRAG + ATYP + IPv4 addr + port = 10 bytes)
    let payload = &recv_buf[10..n];
    let response_str = std::str::from_utf8(payload)?;
    eprintln!("[TEST] Response payload: {:?}", response_str);
    check_payload(response_str);
    Ok(())
}

fn check_payload(response_str: &str) {
    // Verify the response contains our original message + " [ECHO]"
    assert!(
        response_str.contains("Hello, VMess XUDP!"),
        "Response should contain original message"
    );
    assert!(
        response_str.ends_with(" [ECHO]"),
        "Response should end with [ECHO] suffix"
    );

    eprintln!("[TEST] ✓ VMess XUDP UDP echo test passed!");
}
