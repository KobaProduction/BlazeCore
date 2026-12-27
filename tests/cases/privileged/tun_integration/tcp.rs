use super::*;

pub(super) async fn idle() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    // A plain echo peer does not impose an HTTP header or keep-alive timeout.
    let echo = common::test_servers::start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let config = format!(
        include_str!("tun_tcp_idle_connection.json.in"),
        echo.local_addr().port(),
    );
    let (_guard, _config) = start_blazecore_server_with_sudo(&config)?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _route = add_route_via_device("10.200.249.2/32", "blazecore_idle")?;
    let mut stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(("10.200.249.2", echo.local_addr().port())),
    )
    .await??;
    check_idle(&mut stream).await?;
    eprintln!("[TEST] SUCCESS: TCP connection survived 6 minutes idle");
    Ok(())
}

pub(super) async fn graceful() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;

    let fixture = http_fixture().await?;
    let mut stream = connect_http(&fixture).await?;

    // Request 1MB of data
    stream
        .write_all(b"GET /bytes/1048576 HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await?;
    let total = read_response(&mut stream).await?;
    assert_graceful(total);

    Ok(())
}

fn assert_graceful(total: usize) {
    // Should have received all data (1MB + HTTP headers)
    assert!(
        total >= 1048576,
        "Should receive all 1MB of data, got {} bytes",
        total
    );
    eprintln!(
        "[TEST] SUCCESS: Graceful shutdown preserved all data ({} bytes)",
        total
    );
}

pub(super) async fn half_close() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;

    let fixture = http_fixture().await?;
    let mut stream = connect_http(&fixture).await?;

    // Send request for streaming data
    stream
        .write_all(b"GET /bytes/524288 HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await?;

    // Shutdown write side immediately (half-close)
    stream.shutdown().await?;
    eprintln!("[TEST] Write side shutdown (half-close)");
    let total = read_response(&mut stream).await?;
    assert_half_close(total);

    Ok(())
}

fn assert_half_close(total: usize) {
    assert!(
        total >= 524288,
        "Should receive all data after half-close, got {} bytes",
        total
    );
    eprintln!(
        "[TEST] SUCCESS: Half-close handled correctly ({} bytes received)",
        total
    );
}

async fn connect_http(
    fixture: &common::test_fixture::BuiltFixture,
) -> std::io::Result<tokio::net::TcpStream> {
    let tun_vip = fixture.tun_virtual_server_ip().expect("TUN VIP");
    let server_port = fixture.local_server_port().expect("Server port");
    tokio::net::TcpStream::connect(format!("{}:{}", tun_vip, server_port)).await
}

async fn read_response(stream: &mut tokio::net::TcpStream) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt;

    // Read all data - this exercises the graceful shutdown path
    let mut total = 0;
    let mut buf = vec![0u8; 65536];
    loop {
        match stream.read(&mut buf).await? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

async fn check_idle(stream: &mut tokio::net::TcpStream) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    for (message, delay) in [(b"before idle", 0), (b"after idle!", 360)] {
        if delay != 0 {
            eprintln!("[TEST] Waiting 6 minutes to test idle connection survival...");
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
        timeout(Duration::from_secs(5), async {
            stream.write_all(message).await?;
            let mut reply = [0; 11];
            stream.read_exact(&mut reply).await?;
            assert_eq!(&reply, message);
            std::io::Result::Ok(())
        })
        .await??;
    }
    Ok(())
}
