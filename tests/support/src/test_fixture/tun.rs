use super::BuiltFixture;
use aws_lc_rs::digest::{Context, SHA256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

impl BuiltFixture {
    /// Test a request to the local HTTP server via TUN interface.
    ///
    /// This routes traffic through the TUN device instead of using an HTTP proxy.
    /// Requires TUN entry to be configured.
    pub async fn test_local_server_via_tun(
        &self,
        path: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let (_, virtual_ip, port) = self.tun_address()?;

        // Traffic to virtual_ip goes through TUN, then netstack forwards to local server
        let url = format!("http://{}:{}{}", virtual_ip, port, path);

        let options = crate::curl::CurlOptions::new().timeout(30);

        let output = crate::curl::run_curl(&url, options).await?;
        Self::check_tun_output(&output);

        Ok(output.stdout)
    }

    /// Test a streaming request to the local HTTP server via TUN (discards output).
    /// Returns the elapsed time.
    pub async fn test_local_server_streaming_via_tun(
        &self,
        path: &str,
        timeout_secs: u32,
    ) -> Result<std::time::Duration, Box<dyn std::error::Error>> {
        let (tun_iface, virtual_ip, port) = self.tun_address()?;

        let url = format!("http://{}:{}{}", virtual_ip, port, path);

        let options = crate::curl::CurlOptions::new()
            .timeout(timeout_secs)
            .discard_output(true)
            .interface(tun_iface);

        let start = std::time::Instant::now();
        let output = crate::curl::run_curl(&url, options).await?;
        let elapsed = start.elapsed();
        Self::check_tun_output(&output);

        Ok(elapsed)
    }

    fn check_tun_output(output: &std::process::Output) {
        assert!(
            output.status.success(),
            "curl via TUN failed with exit code: {:?}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Test a verified streaming request to the local HTTP server via TUN.
    ///
    /// Uses /bytes_verified/N endpoint which returns N bytes of data followed by
    /// 32-byte SHA256 digest. Verifies data integrity.
    pub async fn test_local_server_streaming_verified_via_tun(
        &self,
        data_size: u64,
        timeout_secs: u64,
    ) -> Result<std::time::Duration, Box<dyn std::error::Error>> {
        let (_, virtual_ip, port) = self.tun_address()?;

        let start = std::time::Instant::now();
        let mut stream = Self::request_over_tun(virtual_ip, port, data_size).await?;
        let headers = read_tun_headers(&mut stream, timeout_secs).await?;
        check_length(&headers, data_size)?;
        let hasher = read_payload(&mut stream, data_size, timeout_secs).await?;
        check_digest(&mut stream, hasher, timeout_secs).await?;

        Ok(start.elapsed())
    }

    async fn request_over_tun(
        virtual_ip: &str,
        port: u16,
        data_size: u64,
    ) -> Result<TcpStream, Box<dyn std::error::Error>> {
        // Connect directly to the virtual IP (goes through TUN -> netstack -> local server)
        let addr = format!("{}:{}", virtual_ip, port);
        let mut stream = timeout(
            std::time::Duration::from_secs(10),
            TcpStream::connect(&addr),
        )
        .await??;

        // Send HTTP request
        let request = format!(
            "GET /bytes_verified/{} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
            data_size, virtual_ip, port
        );
        stream.write_all(request.as_bytes()).await?;
        Ok(stream)
    }
}

impl BuiltFixture {
    fn tun_address(&self) -> crate::TestResult<(&str, &str, u16)> {
        let tun_iface = self
            .tun_interface
            .as_ref()
            .ok_or("TUN entry not configured")?;
        let virtual_ip = self
            .tun_virtual_server_ip
            .as_ref()
            .ok_or("TUN virtual server IP not configured")?;
        let port = self.local_server_port.ok_or("No local server configured")?;
        Ok((tun_iface, virtual_ip, port))
    }
}

async fn read_tun_headers(
    stream: &mut TcpStream,
    timeout_secs: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Read headers
    let mut header_buf = Vec::with_capacity(1024);
    loop {
        let mut byte = [0u8; 1];
        timeout(
            std::time::Duration::from_secs(timeout_secs),
            stream.read_exact(&mut byte),
        )
        .await??;
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(header_buf)
}
fn check_length(header_buf: &[u8], data_size: u64) -> Result<(), Box<dyn std::error::Error>> {
    // Parse Content-Length
    let header_str = String::from_utf8_lossy(header_buf);
    let content_length: u64 = header_str
        .lines()
        .find(|l| l.to_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|v| v.trim().parse().ok())
        .ok_or("Missing Content-Length header")?;

    let expected_total = data_size + 32; // data + SHA256 digest
    if content_length != expected_total {
        return Err(format!(
            "Unexpected Content-Length: {} (expected {})",
            content_length, expected_total
        )
        .into());
    }
    Ok(())
}
async fn read_payload(
    stream: &mut TcpStream,
    data_size: u64,
    timeout_secs: u64,
) -> Result<Context, Box<dyn std::error::Error>> {
    // Stream body and compute digest
    let mut hasher = Context::new(&SHA256);
    let mut data_remaining = data_size;
    let mut buf = [0u8; 65536];

    while data_remaining > 0 {
        let to_read = std::cmp::min(data_remaining as usize, buf.len());
        let n = timeout(
            std::time::Duration::from_secs(timeout_secs),
            stream.read(&mut buf[..to_read]),
        )
        .await??;
        if n == 0 {
            return Err("Unexpected EOF while reading data".into());
        }
        hasher.update(&buf[..n]);
        data_remaining -= n as u64;
    }
    Ok(hasher)
}
async fn check_digest(
    stream: &mut TcpStream,
    hasher: Context,
    timeout_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read server's digest
    let mut server_digest = [0u8; 32];
    timeout(
        std::time::Duration::from_secs(timeout_secs),
        stream.read_exact(&mut server_digest),
    )
    .await??;

    // Verify
    let computed = hasher.finish();
    if computed.as_ref() != server_digest {
        return Err("Digest mismatch! Data corruption detected".into());
    }
    Ok(())
}
