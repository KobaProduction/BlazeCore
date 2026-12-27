use super::*;

pub(super) async fn check_hint(
    ip: &str,
    port: u16,
    hint: &str,
    target: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut control = TcpStream::connect((ip, port)).await?;
    let relay = negotiate_relay(&mut control, hint).await?;
    let socket = tokio::net::UdpSocket::bind((control.local_addr()?.ip(), 0)).await?;
    let response = send_udp_datagram(
        &socket,
        relay,
        &SocksDestination::Ip(target),
        b"hint",
        Duration::from_secs(3),
    )
    .await?;
    assert_eq!(response, b"hint [ECHO]");
    Ok(())
}

pub(super) async fn negotiate_relay(
    control: &mut tokio::net::TcpStream,
    hint: &str,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    control.write_all(&[5, 1, 0]).await?;
    let mut auth = [0; 2];
    control.read_exact(&mut auth).await?;
    assert_eq!(auth, [5, 0]);
    let mut request = encode_udp_datagram(&SocksDestination::Ip(hint.parse()?), b"")?;
    request[..3].copy_from_slice(&[5, 3, 0]);
    control.write_all(&request).await?;
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await?;
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let relay = std::net::SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    Ok(relay)
}

pub(super) async fn receive_rapid(
    association: &Socks5UdpAssociation,
    pending: &mut HashSet<Vec<u8>>,
) -> io::Result<()> {
    let mut response_buf = vec![0u8; 65536];
    while !pending.is_empty() {
        let (length, source) = association.socket().recv_from(&mut response_buf).await?;
        validate_source(source, association)?;
        let payload = decode_udp_datagram(&response_buf[..length])?;
        if !pending.remove(payload) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected or duplicate rapid response: {payload:?}"),
            ));
        }
    }
    Ok::<(), io::Error>(())
}

pub(super) fn validate_source(
    source: std::net::SocketAddr,
    association: &Socks5UdpAssociation,
) -> io::Result<()> {
    if source != association.relay_addr() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SOCKS5 UDP response came from {source}, expected {}",
                association.relay_addr()
            ),
        ));
    }
    Ok(())
}

pub(super) async fn send_rapid(
    association: &Socks5UdpAssociation,
    target: &SocksDestination,
    pending: &mut HashSet<Vec<u8>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for i in 0..20 {
        let request = encode_udp_datagram(target, format!("RAPID-{i:04}").as_bytes())?;
        let sent = association
            .socket()
            .send_to(&request, association.relay_addr())
            .await?;
        assert_eq!(sent, request.len());
    }
    timeout(Duration::from_secs(5), receive_rapid(association, pending))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "rapid responses timed out"))??;
    Ok(())
}

pub(super) async fn check_endpoints(
    association: Socks5UdpAssociation,
    targets: [Endpoint; 3],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for (target, (name, suffix)) in &targets {
        let msg = format!("Hello {}", name);
        let response = association.send_to(*target, msg.as_bytes()).await?;
        assert_eq!(response, [msg.as_bytes(), *suffix].concat());
        eprintln!("[TEST] {} responded correctly", name);
    }

    // Interleave packets to different destinations
    for i in 0..5 {
        for (target, (name, suffix)) in &targets {
            let msg = format!("{}-round-{}", name, i);
            let response = association.send_to(*target, msg.as_bytes()).await?;
            assert_eq!(response, [msg.as_bytes(), *suffix].concat());
        }
    }

    eprintln!("[TEST] Multi-destination test PASSED");
    Ok(())
}

pub(super) fn address(
    (ip, port): RelayAddress,
) -> Result<std::net::SocketAddr, std::net::AddrParseError> {
    format!("{ip}:{port}").parse()
}

pub(super) async fn close_then_send(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    target: SocksDestination,
) -> std::io::Error {
    let (socket, relay) = association.close_control();
    eprintln!("[TEST] TCP connection dropped");

    // Give server time to detect the close
    sleep(Duration::from_millis(500)).await;

    // UDP should no longer work - the relay should be terminated
    // We expect this to timeout or fail
    let result = send_udp_datagram(
        &socket,
        relay,
        &target,
        b"After close",
        Duration::from_millis(500),
    )
    .await;

    result.expect_err("UDP relay remained available after its control connection closed")
}

pub(super) fn assert_relay_closed(error: std::io::Error) {
    // Winsock reports ICMP Port Unreachable for UDP as WSAECONNRESET.
    const WSAECONNRESET: i32 = 10054;
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
        ) || (cfg!(windows) && error.raw_os_error() == Some(WSAECONNRESET)),
        "unexpected error after closing UDP relay control connection: {error}"
    );
    eprintln!("[TEST] UDP correctly fails after TCP close");
}

pub(super) async fn single_exchange(
    ip: &str,
    port: u16,
    target: std::net::SocketAddr,
    message: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let association = Socks5UdpAssociation::connect(ip, port).await?;
    let response = association.send_to(target, message).await?;
    assert_eq!(response, [message, b" [ECHO]"].concat());
    Ok(())
}

pub(super) async fn check_connections(
    associations: &[(Socks5UdpAssociation, usize)],
    target: std::net::SocketAddr,
    label: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Verify all associations work independently
    for (association, id) in associations {
        let msg = format!("{label}-{}", id);
        let response = association.send_to(target, msg.as_bytes()).await?;
        assert_eq!(response, [msg.as_bytes(), b" [ECHO]"].concat());
    }
    Ok(())
}

pub(super) async fn open_connections(
    blazecore_ip: String,
    blazecore_port: u16,
    num_associations: usize,
) -> Result<Connections, Box<dyn std::error::Error + Send + Sync>> {
    let mut associations = Vec::new();

    for i in 0..num_associations {
        let association = Socks5UdpAssociation::connect(&blazecore_ip, blazecore_port).await?;
        eprintln!(
            "[TEST] Created association {} at {}",
            i,
            association.relay_addr()
        );
        associations.push((association, i));
    }
    Ok(associations)
}

pub(super) async fn send_wrong_auth(
    control: &mut tokio::net::TcpStream,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let username = b"wronguser";
    let password = b"wrongpass";
    let mut auth_request = Vec::with_capacity(username.len() + password.len() + 3);
    auth_request.extend_from_slice(&[1, username.len() as u8]);
    auth_request.extend_from_slice(username);
    auth_request.push(password.len() as u8);
    auth_request.extend_from_slice(password);
    control.write_all(&auth_request).await?;
    Ok(())
}

pub(super) async fn assert_auth_rejected(
    control: &mut tokio::net::TcpStream,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut response = [0; 2];
    timeout(Duration::from_secs(5), control.read_exact(&mut response)).await??;
    assert_eq!(response, [1, 1]);
    match timeout(Duration::from_secs(5), control.read(&mut response))
        .await
        .expect("server did not close the connection after rejecting credentials")
    {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Ok(length) => panic!(
            "server sent bytes after authentication rejection: {:02x?}",
            &response[..length]
        ),
        Err(error) => panic!("unexpected authentication rejection error: {error}"),
    }
    Ok(())
}

pub(super) async fn retry_correct_password(
    blazecore_ip: String,
    blazecore_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _association = timeout(
        Duration::from_secs(5),
        Socks5UdpAssociation::connect_with_password(
            &blazecore_ip,
            blazecore_port,
            "correctuser",
            "correctpass",
        ),
    )
    .await
    .expect("server stopped accepting connections after rejecting credentials")?;
    Ok(())
}
