//! Curl helper utilities for integration tests

use std::process::Output;

/// Options for configuring curl requests
pub struct CurlOptions {
    /// HTTP proxy to use (e.g., "http://127.0.0.1:8080")
    pub proxy: Option<String>,
    /// Network interface to use (e.g., "eth0", "tun0")
    pub interface: Option<String>,
    /// Accept insecure/self-signed TLS certificates
    pub insecure: bool,
    /// Force specific TLS version (e.g., "1.2" or "1.3")
    pub tls_version: Option<String>,
    /// Maximum TLS version (e.g., "1.2" to force exactly TLS 1.2)
    pub tls_max_version: Option<String>,
    /// Request timeout in seconds
    pub timeout_secs: u32,
    /// Custom HTTP headers
    pub headers: Vec<(String, String)>,
    /// Binary data to POST (sent via stdin using --data-binary @-)
    pub post_data: Option<Vec<u8>>,
    /// HTTP method (e.g., "GET", "POST", "PUT", etc.)
    pub method: Option<String>,
    /// DNS resolve entries (e.g., "example.com:443:127.0.0.1")
    pub resolve: Vec<String>,
    /// Discard the response body for benchmarking large transfers.
    pub discard_output: bool,
    /// Fail on HTTP error responses (4xx, 5xx) - uses curl --fail
    pub fail_on_http_error: bool,
    /// Force HTTP version: "1.1" or "2"
    pub http_version: Option<String>,
    /// Include HTTP response headers in output (-i)
    pub include_headers: bool,
    /// Write response headers to stderr (-D /dev/stderr)
    pub headers_to_stderr: bool,
}

impl Default for CurlOptions {
    fn default() -> Self {
        Self {
            proxy: None,
            interface: None,
            insecure: false,
            tls_version: None,
            tls_max_version: None,
            timeout_secs: 10,
            headers: Vec::new(),
            post_data: None,
            method: None,
            resolve: Vec::new(),
            discard_output: false,
            fail_on_http_error: false,
            http_version: None,
            include_headers: false,
            headers_to_stderr: false,
        }
    }
}

impl CurlOptions {
    /// Create new curl options with defaults
    pub fn new() -> Self {
        Self::default()
    }

    /// Set HTTP proxy
    pub fn proxy(mut self, proxy: impl Into<String>) -> Self {
        self.proxy = Some(proxy.into());
        self
    }

    /// Set network interface to use (e.g., "tun0", "eth0")
    pub fn interface(mut self, iface: impl Into<String>) -> Self {
        self.interface = Some(iface.into());
        self
    }

    /// Accept insecure TLS certificates
    pub fn insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    /// Force specific TLS version
    pub fn tls_version(mut self, version: impl Into<String>) -> Self {
        self.tls_version = Some(version.into());
        self
    }

    /// Set maximum TLS version
    pub fn tls_max_version(mut self, version: impl Into<String>) -> Self {
        self.tls_max_version = Some(version.into());
        self
    }

    /// Set request timeout
    pub fn timeout(mut self, secs: u32) -> Self {
        self.timeout_secs = secs;
        self
    }

    /// Add a custom HTTP header
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set binary data to POST (will be sent via stdin to curl using --data-binary @-)
    pub fn post_data(mut self, data: Vec<u8>) -> Self {
        self.post_data = Some(data);
        self
    }

    /// Set HTTP method (e.g., "GET", "POST", "PUT", etc.)
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Set request body (alias for post_data for consistency)
    pub fn body(mut self, data: Vec<u8>) -> Self {
        self.post_data = Some(data);
        self
    }

    /// Add a DNS resolve entry (e.g., "example.com:443:127.0.0.1")
    pub fn resolve(mut self, entry: impl Into<String>) -> Self {
        self.resolve.push(entry.into());
        self
    }

    /// Discard the response body for benchmarking large transfers.
    pub fn discard_output(mut self, discard: bool) -> Self {
        self.discard_output = discard;
        self
    }

    /// Fail on HTTP error responses (4xx, 5xx) - uses curl --fail
    pub fn fail_on_http_error(mut self, fail: bool) -> Self {
        self.fail_on_http_error = fail;
        self
    }

    /// Force HTTP version ("1.1" or "2")
    pub fn http_version(mut self, version: impl Into<String>) -> Self {
        self.http_version = Some(version.into());
        self
    }

    /// Include HTTP response headers in output (-i)
    pub fn include_headers(mut self, include: bool) -> Self {
        self.include_headers = include;
        self
    }

    /// Write HTTP response headers to stderr (-D /dev/stderr)
    pub fn headers_to_stderr(mut self, enabled: bool) -> Self {
        self.headers_to_stderr = enabled;
        self
    }
}

/// Run curl command with the given options
///
/// Dropping the request future requests termination of the direct curl child.
/// Cancellation reaping is best effort and may complete after the future is dropped.
/// Normal completion and stdin errors await child cleanup.
/// Handles common curl options including:
/// - HTTP proxy support
/// - TLS configuration
/// - Timeout handling
/// - POST data via stdin (using --data-binary @-)
/// - Automatic --noproxy="" to ignore no_proxy env var
///
/// # Arguments
/// * `url` - Target URL to fetch
/// * `options` - Curl configuration options
///
/// # Returns
/// Command output with stdout/stderr
pub async fn run_curl(url: &str, options: CurlOptions) -> std::io::Result<Output> {
    let command = curl_command(url, &options);
    run_curl_command(command, options.post_data).await
}

fn curl_command(url: &str, options: &CurlOptions) -> tokio::process::Command {
    let mut cmd = base_command();
    configure_connection(&mut cmd, options);

    configure_curl_tls(&mut cmd, options);
    configure_request(&mut cmd, options);
    configure_output(&mut cmd, options);

    configure_curl_http(&mut cmd, options);

    cmd.arg(url);
    cmd
}

fn base_command() -> tokio::process::Command {
    let curl = std::env::var_os("BLAZECORE_TEST_CURL_BIN").unwrap_or_else(|| {
        if std::path::Path::new("/usr/bin/curl").is_file() {
            "/usr/bin/curl".into()
        } else {
            "curl".into()
        }
    });
    let mut cmd = tokio::process::Command::new(curl);
    cmd.arg("-q").kill_on_drop(true);
    clear_proxies(&mut cmd);
    cmd
}

fn clear_proxies(cmd: &mut tokio::process::Command) {
    // Explicitly unset proxy environment variables to prevent interference
    // as setting --noproxy is not sufficient
    cmd.env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY");
}

fn configure_connection(cmd: &mut tokio::process::Command, options: &CurlOptions) {
    if let Some(proxy) = &options.proxy {
        cmd.arg("--proxy").arg(proxy);
    }

    if let Some(iface) = &options.interface {
        cmd.arg("--interface").arg(iface);
    }
}

fn configure_request(cmd: &mut tokio::process::Command, options: &CurlOptions) {
    use std::process::Stdio;
    for (name, value) in &options.headers {
        cmd.arg("-H").arg(format!("{}: {}", name, value));
    }

    for entry in &options.resolve {
        cmd.arg("--resolve").arg(entry);
    }

    if let Some(method) = &options.method {
        cmd.arg("-X").arg(method);
    }

    if options.post_data.is_some() {
        cmd.arg("--data-binary").arg("@-");
        cmd.stdin(Stdio::piped());
    }
}

fn configure_output(cmd: &mut tokio::process::Command, options: &CurlOptions) {
    cmd.arg("--silent")
        .arg("--show-error")
        .arg("--no-buffer") // Disable output buffering for more realistic traffic patterns
        .arg("--max-time")
        .arg(options.timeout_secs.to_string());

    if options.fail_on_http_error {
        cmd.arg("--fail");
    }

    if options.discard_output {
        let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
        cmd.arg("-o").arg(null_device);
    }
}

fn configure_curl_tls(cmd: &mut tokio::process::Command, options: &CurlOptions) {
    if options.insecure {
        cmd.arg("--insecure");
    }

    if let Some(version) = &options.tls_version {
        cmd.arg(format!("--tlsv{}", version));
    }

    if let Some(max_version) = &options.tls_max_version {
        cmd.arg("--tls-max").arg(max_version);
    }
}

fn configure_curl_http(cmd: &mut tokio::process::Command, options: &CurlOptions) {
    match options.http_version.as_deref() {
        Some("1.1") => {
            cmd.arg("--http1.1");
        }
        Some("2") => {
            cmd.arg("--http2");
        }
        _ => {}
    }

    if options.include_headers {
        cmd.arg("-i");
    }

    if options.headers_to_stderr {
        cmd.arg("-D").arg("/dev/stderr");
    }
}

async fn run_curl_command(
    mut cmd: tokio::process::Command,
    data: Option<Vec<u8>>,
) -> std::io::Result<Output> {
    use std::process::Stdio;

    let Some(data) = data else {
        return cmd.stdin(Stdio::null()).output().await;
    };

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    send_body(&mut child, data).await?;
    child.wait_with_output().await
}

async fn send_body(child: &mut tokio::process::Child, data: Vec<u8>) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    if let Some(mut stdin) = child.stdin.take() {
        let written = async {
            stdin.write_all(&data).await?;
            stdin.flush().await
        }
        .await;
        drop(stdin);
        if let Err(error) = written {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(error);
        }
    }
    Ok(())
}

/// Extracts the last HTTP status from headers emitted by curl.
pub fn response_status(output: &Output) -> Option<u16> {
    response_status_from_headers(
        output
            .stderr
            .split(|byte| *byte == b'\n')
            .chain(output.stdout.split(|byte| *byte == b'\n')),
    )
}

fn response_status_from_headers<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Option<u16> {
    lines
        .filter_map(|line| {
            let line = std::str::from_utf8(line).ok()?;
            let mut fields = line.trim_end_matches('\r').split_ascii_whitespace();
            fields.next()?.starts_with("HTTP/").then_some(())?;
            fields.next()?.parse().ok()
        })
        .last()
}

/// Convenient wrapper for simple HTTP GET requests through a proxy
pub async fn curl_via_proxy(proxy_url: &str, target_url: &str) -> std::io::Result<Output> {
    run_curl(target_url, CurlOptions::new().proxy(proxy_url).timeout(10)).await
}

/// Convenient wrapper for HTTPS GET requests through a proxy with insecure flag
pub async fn curl_https_insecure_via_proxy(
    proxy_url: &str,
    target_url: &str,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .insecure(true)
            .timeout(10),
    )
    .await
}

/// Convenient wrapper for TLS 1.2 HTTPS GET requests through a proxy
pub async fn curl_https_tls12_via_proxy(
    proxy_url: &str,
    target_url: &str,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .insecure(true)
            .tls_version("1.2")
            .tls_max_version("1.2")
            .timeout(10),
    )
    .await
}

/// Convenient wrapper for direct HTTP GET (no proxy)
pub async fn curl_direct(target_url: &str) -> std::io::Result<Output> {
    run_curl(target_url, CurlOptions::new().timeout(5)).await
}

/// Convenient wrapper for direct HTTPS GET with insecure flag (no proxy)
pub async fn curl_https_insecure_direct(target_url: &str) -> std::io::Result<Output> {
    run_curl(target_url, CurlOptions::new().insecure(true).timeout(5)).await
}

/// Convenient wrapper for direct HTTPS GET with TLS 1.2 (no proxy)
pub async fn curl_https_tls12_direct(target_url: &str) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .insecure(true)
            .tls_version("1.2")
            .tls_max_version("1.2")
            .timeout(5),
    )
    .await
}

/// Convenient wrapper for POST requests via proxy
pub async fn curl_post_via_proxy(
    proxy_url: &str,
    target_url: &str,
    data: Vec<u8>,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .post_data(data)
            .timeout(30),
    )
    .await
}

/// Convenient wrapper for POST requests via proxy over HTTPS
pub async fn curl_post_https_via_proxy(
    proxy_url: &str,
    target_url: &str,
    data: Vec<u8>,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .insecure(true)
            .post_data(data)
            .timeout(30),
    )
    .await
}

/// Convenient wrapper for POST requests via proxy over HTTPS/TLS 1.3
pub async fn curl_post_https_tls13_via_proxy(
    proxy_url: &str,
    target_url: &str,
    data: Vec<u8>,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .insecure(true)
            .tls_version("1.3")
            .tls_max_version("1.3")
            .post_data(data)
            .timeout(30),
    )
    .await
}

/// Convenient wrapper for POST requests via proxy over HTTPS/TLS 1.2
pub async fn curl_post_https_tls12_via_proxy(
    proxy_url: &str,
    target_url: &str,
    data: Vec<u8>,
) -> std::io::Result<Output> {
    run_curl(
        target_url,
        CurlOptions::new()
            .proxy(proxy_url)
            .insecure(true)
            .tls_version("1.2")
            .tls_max_version("1.2")
            .post_data(data)
            .timeout(30),
    )
    .await
}

#[cfg(test)]
#[path = "curl/tests.rs"]
mod tests;
