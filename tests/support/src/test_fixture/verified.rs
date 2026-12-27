use super::*;
use aws_lc_rs::digest::{Context, SHA256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

impl BuiltFixture {
    /// Test a verified streaming request to the local HTTP server.
    ///
    /// Uses /bytes_verified/N endpoint which returns N bytes of data followed by
    /// 32-byte SHA256 digest. Client computes digest while streaming and verifies
    /// it matches the server's digest at the end.
    ///
    /// Returns the elapsed time on success, or error if verification fails.
    pub async fn test_local_server_streaming_verified(
        &self,
        data_size: u64,
        timeout_secs: u64,
    ) -> Result<std::time::Duration, Box<dyn std::error::Error>> {
        let (ip, port, is_https) = self.verified_endpoint()?;

        let start = std::time::Instant::now();

        // Connect to proxy
        let proxy_addr = format!("{}:{}", self.entry_ip, self.entry_port);
        let stream = timeout(Duration::from_secs(10), TcpStream::connect(&proxy_addr)).await??;
        if is_https {
            verified_https(stream, ip, port, data_size, timeout_secs).await?;
        } else {
            verified_http(stream, ip, port, data_size, timeout_secs).await?;
        }
        completed(start, data_size)
    }

    fn verified_endpoint(&self) -> TransferResult<(&str, u16, bool)> {
        let ip = self
            .local_server_ip
            .as_ref()
            .ok_or("No local server configured")?;
        let port = self.local_server_port.ok_or("No local server configured")?;

        let is_https = matches!(
            self.local_server_protocol,
            Some(LocalServerProtocol::HttpsTls13) | Some(LocalServerProtocol::HttpsTls12)
        );
        Ok((ip, port, is_https))
    }
}

type TransferResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// Helper to read headers from any AsyncRead stream
async fn read_headers<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout_secs: u64,
) -> TransferResult<(String, Option<u64>)> {
    let header_buf = header_bytes(stream, timeout_secs).await?;

    let headers_str = String::from_utf8_lossy(&header_buf).to_string();
    let mut content_length = None;
    for line in headers_str.lines() {
        if line.to_lowercase().starts_with("content-length:")
            && let Some(v) = line.split(':').nth(1).map(str::trim)
        {
            content_length = v.parse().ok();
        }
    }
    Ok((headers_str, content_length))
}

// Helper to stream and verify body from any AsyncRead stream
async fn stream_and_verify<R: AsyncRead + Unpin>(
    stream: &mut R,
    data_size: u64,
    total_size: u64,
    timeout_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut hasher = Context::new(&SHA256);
    let mut bytes_read = 0u64;
    let mut digest_buf = Vec::with_capacity(32);
    let mut read_buf = vec![0u8; 64 * 1024];

    while bytes_read < total_size {
        let n = read_chunk(stream, &mut read_buf, bytes_read, total_size, timeout_secs).await?;
        bytes_read = accept_chunk(
            &read_buf[..n],
            bytes_read,
            data_size,
            &mut hasher,
            &mut digest_buf,
        );
    }
    compare_digest(hasher, digest_buf)
}

fn compare_digest(hasher: Context, digest_buf: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    if digest_buf.len() != 32 {
        return Err(format!(
            "Digest buffer wrong size: expected 32, got {}",
            digest_buf.len()
        )
        .into());
    }

    let computed = hasher.finish();
    log_digests(computed.as_ref(), &digest_buf);
    if computed.as_ref() != &digest_buf[..] {
        return Err(format!(
            "SHA256 digest mismatch!\n  Expected: {:02x?}\n  Computed: {:02x?}",
            &digest_buf[..],
            computed.as_ref()
        )
        .into());
    }
    Ok(())
}

fn log_digests(computed: &[u8], digest_buf: &[u8]) {
    let computed_hex: String = computed.iter().map(|b| format!("{:02x}", b)).collect();
    let received_hex: String = digest_buf.iter().map(|b| format!("{:02x}", b)).collect();
    eprintln!("[CLIENT] SHA256 computed: {}", computed_hex);
    eprintln!("[CLIENT] SHA256 received: {}", received_hex);
}

// TLS handshake through the tunnel (skip cert verification for self-signed test certs)
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

async fn tunnel(mut stream: TcpStream, ip: &str, port: u16) -> TransferResult<TcpStream> {
    // Send CONNECT request to establish tunnel
    let connect_req = format!(
        "CONNECT {}:{} HTTP/1.1\r\n\
                 Host: {}:{}\r\n\
                 \r\n",
        ip, port, ip, port
    );
    stream.write_all(connect_req.as_bytes()).await?;
    accept_tunnel(stream).await
}
async fn accept_tunnel(stream: TcpStream) -> TransferResult<TcpStream> {
    // Read CONNECT response
    let mut buf_reader = BufReader::new(stream);
    let mut response_line = String::new();
    buf_reader.read_line(&mut response_line).await?;
    if !response_line.starts_with("HTTP/1.1 200") && !response_line.starts_with("HTTP/1.0 200") {
        return Err(format!("CONNECT failed: {}", response_line.trim()).into());
    }
    // Read remaining headers until empty line
    loop {
        let mut line = String::new();
        buf_reader.read_line(&mut line).await?;
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(buf_reader.into_inner())
}
async fn secure(
    stream: TcpStream,
    ip: &str,
) -> TransferResult<tokio_rustls::client::TlsStream<TcpStream>> {
    let tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(InsecureCertVerifier))
        .with_no_client_auth();

    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config));
    let ip_owned = ip.to_owned();
    let server_name = rustls::pki_types::ServerName::try_from(ip_owned).unwrap_or_else(|_| {
        rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap()
    });
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(tls_stream)
}

async fn verified_https(
    stream: TcpStream,
    ip: &str,
    port: u16,
    data_size: u64,
    timeout_secs: u64,
) -> TransferResult {
    let stream = tunnel(stream, ip, port).await?;
    let mut tls_stream = secure(stream, ip).await?;

    // Send HTTP request over TLS (relative URL since we're tunneled)
    let request = format!(
        "GET /bytes_verified/{} HTTP/1.1\r\n\
                 Host: {}:{}\r\n\
                 Connection: close\r\n\
                 \r\n",
        data_size, ip, port
    );
    tls_stream.write_all(request.as_bytes()).await?;
    verify_response(&mut tls_stream, data_size, timeout_secs).await
}
async fn verified_http(
    mut stream: TcpStream,
    ip: &str,
    port: u16,
    data_size: u64,
    timeout_secs: u64,
) -> TransferResult {
    let request = format!(
        "GET http://{}:{}/bytes_verified/{} HTTP/1.1\r\n\
                 Host: {}:{}\r\n\
                 Connection: close\r\n\
                 \r\n",
        ip, port, data_size, ip, port
    );
    stream.write_all(request.as_bytes()).await?;
    verify_response(&mut stream, data_size, timeout_secs).await
}
async fn verify_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    data_size: u64,
    timeout_secs: u64,
) -> TransferResult {
    let (headers_str, content_length) = read_headers(stream, timeout_secs).await?;
    let total_size = check_headers(&headers_str, content_length, data_size)?;

    stream_and_verify(stream, data_size, total_size, timeout_secs).await?;
    Ok(())
}

fn check_headers(
    headers_str: &str,
    content_length: Option<u64>,
    data_size: u64,
) -> TransferResult<u64> {
    if !headers_str.starts_with("HTTP/1.1 200") && !headers_str.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "HTTP request failed: {}",
            headers_str.lines().next().unwrap_or("")
        )
        .into());
    }

    let total_size = content_length.ok_or("No Content-Length header")?;
    let expected_total = data_size + 32;
    if total_size != expected_total {
        return Err(format!(
            "Content-Length mismatch: expected {}, got {}",
            expected_total, total_size
        )
        .into());
    }
    Ok(total_size)
}
fn completed(start: std::time::Instant, data_size: u64) -> TransferResult<Duration> {
    let elapsed = start.elapsed();
    eprintln!(
        "[VERIFIED] {} bytes transferred and verified in {:.2}s ({:.2} MB/s)",
        data_size,
        elapsed.as_secs_f64(),
        data_size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64()
    );
    Ok(elapsed)
}

async fn header_bytes<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout_secs: u64,
) -> TransferResult<Vec<u8>> {
    let mut header_buf = Vec::with_capacity(1024);
    loop {
        let mut byte = [0u8; 1];
        tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            stream.read_exact(&mut byte),
        )
        .await??;
        header_buf.push(byte[0]);

        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }

        if header_buf.len() > 16384 {
            return Err("HTTP headers too large".into());
        }
    }
    Ok(header_buf)
}

async fn read_chunk<R: AsyncRead + Unpin>(
    stream: &mut R,
    read_buf: &mut [u8],
    bytes_read: u64,
    total_size: u64,
    timeout_secs: u64,
) -> TransferResult<usize> {
    let to_read = std::cmp::min(read_buf.len() as u64, total_size - bytes_read) as usize;
    let n = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        stream.read(&mut read_buf[..to_read]),
    )
    .await??;

    if n == 0 {
        return Err(format!(
            "Unexpected EOF: read {} bytes, expected {}",
            bytes_read, total_size
        )
        .into());
    }
    Ok(n)
}
fn accept_chunk(
    chunk: &[u8],
    bytes_read: u64,
    data_size: u64,
    hasher: &mut Context,
    digest_buf: &mut Vec<u8>,
) -> u64 {
    let chunk_start = bytes_read;
    let chunk_end = bytes_read + chunk.len() as u64;

    if chunk_end <= data_size {
        hasher.update(chunk);
    } else if chunk_start >= data_size {
        digest_buf.extend_from_slice(chunk);
    } else {
        let data_part = (data_size - chunk_start) as usize;
        hasher.update(&chunk[..data_part]);
        digest_buf.extend_from_slice(&chunk[data_part..]);
    }
    chunk_end
}
