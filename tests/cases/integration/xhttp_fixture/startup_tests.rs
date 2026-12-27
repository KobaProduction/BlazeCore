use super::*;

#[test]
fn reservation_holds_both_transports_until_handoff() -> Result {
    let reserved = PortReservation::new()?;
    let address = ("0.0.0.0", reserved.port());
    assert_eq!(
        TcpListener::bind(address).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    assert_eq!(
        UdpSocket::bind(address).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(reserved);
    let _tcp = TcpListener::bind(address)?;
    let _udp = UdpSocket::bind(address)?;
    Ok(())
}

#[tokio::test]
async fn constructor_returns_with_destination_listeners_ready() -> Result {
    let fixture = Fixture::new().await?;
    let _destination =
        tokio::net::TcpStream::connect(("127.0.0.1", fixture.target.destination)).await?;
    let mut readiness =
        tokio::net::TcpStream::connect(("127.0.0.1", fixture.destination_ready)).await?;
    readiness.write_all(&[5, 1, 0]).await?;
    let mut response = [0; 2];
    tokio::time::timeout(Duration::from_secs(2), readiness.read_exact(&mut response)).await??;
    assert_eq!(response, [5, 0]);
    Ok(())
}

#[tokio::test]
async fn occupied_port_reports_child_exit_before_readiness_timeout() -> Result {
    let candidate = PortReservation::new()?;
    let port = candidate.port();
    drop(candidate);
    // Deterministically take the released port before the child can bind it.
    let _occupied = TcpListener::bind(("0.0.0.0", port))?;
    let config = serde_json::to_string(&json!([
        {"address":format!("0.0.0.0:{port}"),"protocol":{"type":"socks"}}
    ]))?;
    let (mut process, _config) = start_blazecore_server(&config)?;
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        wait_blazecore_ready(&mut process, port),
    )
    .await?
    .unwrap_err();
    assert_readiness_error(&error, port);
    assert!(!process.try_wait()?.unwrap().success());
    Ok(())
}

fn assert_readiness_error(error: &io::Error, port: u16) {
    assert!(
        error.to_string().contains("exited before SOCKS readiness"),
        "{error}"
    );
    assert!(
        error.to_string().contains(&format!("127.0.0.1:{port}")),
        "{error}"
    );
}
