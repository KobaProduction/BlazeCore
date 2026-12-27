use super::*;

pub(in super::super) async fn connect_tcp_via_socks5(
    socks_ip: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    let mut tcp = TcpStream::connect(format!("{}:{}", socks_ip, socks_port)).await?;
    greet_socks(&mut tcp).await?;

    // SOCKS5 CONNECT to target (domain name)
    let mut connect_req = vec![0x05, 0x01, 0x00, 0x03]; // VER, CMD=CONNECT, RSV, ATYP=DOMAINNAME
    connect_req.push(target_host.len() as u8);
    connect_req.extend_from_slice(target_host.as_bytes());
    connect_req.extend_from_slice(&target_port.to_be_bytes());
    tcp.write_all(&connect_req).await?;

    let mut connect_resp = [0u8; 10];
    tcp.read_exact(&mut connect_resp).await?;
    if connect_resp[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed: status {}", connect_resp[1]).into());
    }

    Ok(tcp)
}

pub(super) async fn greet_socks(
    tcp: &mut tokio::net::TcpStream,
) -> Result<(), Box<dyn std::error::Error>> {
    // SOCKS5 handshake (no auth)
    tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp != [0x05, 0x00] {
        return Err("SOCKS5 handshake failed".into());
    }
    Ok(())
}

/// Sends a TCP request through SOCKS5 to an EOF-driven server.
pub(super) async fn send_tcp_via_socks5(
    socks_ip: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut tcp = connect_tcp_via_socks5(socks_ip, socks_port, target_host, target_port).await?;

    // Send payload
    tcp.write_all(payload).await?;

    // Half-close write side to signal EOF to the echo server
    tcp.shutdown().await?;
    receive_echo(tcp, payload).await
}

async fn receive_echo(
    mut tcp: tokio::net::TcpStream,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Read response with timeout - loop until we get at least payload size + " [ECHO]" (7 bytes)
    let expected_min = payload.len() + 7;
    let mut response_buf = Vec::with_capacity(expected_min + 1024);
    let read_result = timeout(
        Duration::from_secs(10),
        read_tcp_echo(&mut tcp, &mut response_buf, expected_min),
    )
    .await;

    match read_result {
        Ok(Ok(())) => Ok(response_buf),
        Ok(Err(e)) => Err(format!("Read error: {}", e).into()),
        Err(_) => Err("Timeout".into()),
    }
}

/// Sends a request without relying on the peer to propagate a TCP half-close.
#[cfg(feature = "optional-peer-tests")]
pub(super) async fn send_tcp_stream_via_socks5(
    socks_ip: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut tcp = connect_tcp_via_socks5(socks_ip, socks_port, target_host, target_port).await?;
    tcp.write_all(payload).await?;

    let mut response = vec![0; payload.len()];
    timeout(Duration::from_secs(10), tcp.read_exact(&mut response)).await??;
    tcp.shutdown().await?;
    Ok(response)
}

#[cfg(feature = "optional-peer-tests")]
pub(super) fn check_large_transfer(
    payload: Vec<u8>,
    response: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Echo server appends " [ECHO]"
    assert!(
        response.len() >= payload.len(),
        "Response too short: {} < {}",
        response.len(),
        payload.len()
    );
    assert_eq!(
        &response[..payload.len()],
        &payload[..],
        "Response data mismatch"
    );

    eprintln!("[TEST] H2MUX VLESS TCP large transfer test passed!");
    Ok(())
}

pub(super) fn assert_client_settings(protocol: &blazecore::config::ClientProxyConfig) {
    use blazecore::config::ClientProxyConfig;
    let ClientProxyConfig::Tls(tls) = protocol else {
        panic!("expected a TLS client")
    };
    let ClientProxyConfig::Vless {
        h2mux: Some(h2mux), ..
    } = tls.protocol.as_ref()
    else {
        panic!("expected a VLESS client with H2MUX")
    };

    assert_eq!(h2mux.max_connections, Some(4));
    assert_eq!(h2mux.min_streams, Some(2));
    assert!(h2mux.padding);
}

pub(super) async fn read_tcp_echo(
    tcp: &mut TcpStream,
    response_buf: &mut Vec<u8>,
    expected_min: usize,
) -> std::io::Result<()> {
    let mut temp_buf = [0u8; 8192];
    loop {
        let n = tcp.read(&mut temp_buf).await?;
        if n == 0 {
            break;
        }
        response_buf.extend_from_slice(&temp_buf[..n]);
        if response_buf.len() >= expected_min {
            break;
        }
    }
    Ok(())
}

pub(super) async fn tcp_response(
    proxy: &RelayAddress,
    echo: &RelayAddress,
    msg: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = send_tcp_via_socks5(&proxy.0, proxy.1, &echo.0, echo.1, msg.as_bytes()).await?;
    let received = std::str::from_utf8(&response)?;
    assert!(
        received.contains(msg),
        "Response does not contain {msg}: got {received}"
    );
    Ok(received.to_owned())
}

pub(super) async fn concurrent_request(proxy: RelayAddress, echo: RelayAddress, i: usize) {
    let msg = format!("Concurrent Message #{i}");
    tcp_response(&proxy, &echo, &msg)
        .await
        .expect("Failed to send request");
    eprintln!("[TEST] Concurrent request {i} completed");
}
