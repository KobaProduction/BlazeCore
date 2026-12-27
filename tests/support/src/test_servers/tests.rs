use super::*;
use std::io;
use std::time::Duration;
use tokio::time::sleep;

const SOCKET_TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn wait_for_listener_close(address: SocketAddr) -> io::Result<()> {
    tokio::time::timeout(SOCKET_TEST_TIMEOUT, async {
        loop {
            match tokio::net::TcpStream::connect(address).await {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return Ok(()),
                Err(error) if error.kind() != io::ErrorKind::ConnectionReset => {
                    return Err(error);
                }
                // A connect already in progress can be reset as the listener closes.
                _ => sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "listener did not refuse connections",
        )
    })?
}

/// Test helper that verifies local HTTP server works and returns correct data size
async fn test_local_http_with_size(data_size: usize) -> Result<(), Box<dyn std::error::Error>> {
    let server = start_local_http_server("127.0.0.1", 0).await?;
    let url = format!("http://{}/bytes/{data_size}", server.local_addr());
    let output = super::super::curl::curl_direct(&url).await?;

    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), data_size);

    Ok(())
}

/// Test helper for HTTPS with TLS 1.3
async fn test_local_https_tls13_with_size(
    data_size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let (cert_path, key_path) = generate_test_cert()?;

    let server = start_local_https_server(
        "127.0.0.1",
        0,
        AsRef::<Path>::as_ref(&cert_path),
        AsRef::<Path>::as_ref(&key_path),
        TlsVersion::Tls13Only,
    )
    .await?;

    let url = format!("https://{}/bytes/{data_size}", server.local_addr());
    let output = super::super::curl::curl_https_insecure_direct(&url).await?;
    check_response(&output, data_size);

    Ok(())
}

/// Test helper for HTTPS with TLS 1.2
async fn test_local_https_tls12_with_size(
    data_size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let (cert_path, key_path) = generate_test_cert()?;

    let server = start_local_https_server(
        "127.0.0.1",
        0,
        AsRef::<Path>::as_ref(&cert_path),
        AsRef::<Path>::as_ref(&key_path),
        TlsVersion::Tls12Only,
    )
    .await?;

    let url = format!("https://{}/bytes/{data_size}", server.local_addr());
    let output = super::super::curl::curl_https_tls12_direct(&url).await?;
    check_response(&output, data_size);

    Ok(())
}

#[tokio::test]
async fn test_local_http_server_works() -> Result<(), Box<dyn std::error::Error>> {
    test_local_http_with_size(1024).await
}

#[tokio::test]
async fn http_server_accepts_request_followed_by_fin() -> std::io::Result<()> {
    let server = start_local_http_server("0.0.0.0", 0).await?;
    // Queues the request and FIN before the current-thread runtime can accept it.
    let mut client = std::net::TcpStream::connect(("127.0.0.1", server.local_addr().port()))?;
    std::io::Write::write_all(
        &mut client,
        b"GET /bytes/1024 HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )?;
    client.shutdown(std::net::Shutdown::Write)?;
    client.set_nonblocking(true)?;
    let mut client = tokio::net::TcpStream::from_std(client)?;
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut response),
    )
    .await??;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.len() >= 1024);
    Ok(())
}

#[tokio::test]
async fn dropping_server_guard_stops_listener() -> Result<(), Box<dyn std::error::Error>> {
    let server = start_local_http_server("127.0.0.1", 0).await?;
    let address = server.local_addr();
    drop(tokio::net::TcpStream::connect(address).await?);
    drop(server);
    wait_for_listener_close(address).await?;

    Ok(())
}

#[tokio::test]
async fn dropping_tls_template_closes_pending_handshake() -> Result<(), Box<dyn std::error::Error>>
{
    let (server, mut stream) = tokio::time::timeout(SOCKET_TEST_TIMEOUT, pending_handshake())
        .await
        .map_err(|_| "TLS test did not reach the handshake checkpoint")??;

    let address = SocketAddr::from(([127, 0, 0, 1], server.local_addr().port()));
    drop(server);
    tokio::time::timeout(SOCKET_TEST_TIMEOUT, stream.read_to_end(&mut Vec::new()))
        .await
        .map_err(|_| "pending TLS connection did not close")??;
    wait_for_listener_close(address).await?;
    Ok(())
}

#[tokio::test]
async fn udp_echo_server_is_owned_by_guard() -> Result<(), Box<dyn std::error::Error>> {
    let server = start_udp_echo_server("127.0.0.1", 0).await?;
    let addr = server.local_addr();
    assert_ne!(addr.port(), 0);
    check_udp_echo(addr).await?;

    drop(server);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if UdpSocket::bind(addr).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

async fn check_udp_echo(addr: std::net::SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(b"hello", addr).await?;
    let mut response = [0; 32];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response)).await??;
    assert_eq!(&response[..length], b"hello [ECHO]");
    Ok(())
}

#[tokio::test]
async fn asymmetric_udp_echo_uses_the_response_socket() -> Result<(), Box<dyn std::error::Error>> {
    let (server, response_address) =
        start_udp_asymmetric_echo_server("127.0.0.1", 0, "127.0.0.2", 0, b" response").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(b"request", server.local_addr()).await?;

    let mut response = [0; 32];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response)).await??;
    assert_eq!(peer, response_address);
    assert_eq!(&response[..length], b"request response");
    Ok(())
}

#[tokio::test]
async fn test_local_https_tls13_server_works() -> Result<(), Box<dyn std::error::Error>> {
    test_local_https_tls13_with_size(1024).await
}

#[tokio::test]
async fn test_local_https_tls12_server_works() -> Result<(), Box<dyn std::error::Error>> {
    test_local_https_tls12_with_size(1024).await
}

fn check_response(output: &std::process::Output, data_size: usize) {
    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), data_size);
}

async fn pending_handshake() -> crate::TestResult<(TestServer, tokio::net::TcpStream)> {
    let server = start_reality_tls_template().await?;
    let address = ("127.0.0.1", server.local_addr().port());
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    let mut client = handshake_client()?;
    let mut hello = Vec::new();
    client.write_tls(&mut hello)?;
    stream.write_all(&hello).await?;

    // Receiving ServerHello proves the connection is owned by a handshake task,
    // not merely queued on the listener. No client Finished is sent.
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    assert_eq!(header[0], 22);
    let mut body = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
    stream.read_exact(&mut body).await?;
    assert_eq!(body[0], 2);
    assert!(client.is_handshaking());

    Ok::<_, Box<dyn std::error::Error>>((server, stream))
}

fn handshake_client() -> Result<rustls::ClientConnection, Box<dyn std::error::Error>> {
    let config = rustls::ClientConfig::builder_with_provider(
        reality_tls_template_config()?.crypto_provider().clone(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let client = rustls::ClientConnection::new(Arc::new(config), "localhost".try_into()?)?;
    Ok(client)
}
