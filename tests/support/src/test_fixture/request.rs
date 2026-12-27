use super::*;

impl BuiltFixture {
    /// Test an HTTP request through the proxy chain to the internet
    pub async fn test_http(&self, url: &str) -> Result<(), Box<dyn std::error::Error>> {
        use crate::curl::*;

        let output = run_curl(
            url,
            CurlOptions::new()
                .proxy(format!("http://{}:{}", self.entry_ip, self.entry_port))
                .timeout(10),
        )
        .await?;

        assert!(
            output.status.success(),
            "curl failed with exit code: {:?}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );

        Ok(())
    }

    /// Test an HTTP request with custom curl options
    pub async fn test_http_with_options(
        &self,
        url: &str,
        mut options: crate::curl::CurlOptions,
    ) -> Result<std::process::Output, Box<dyn std::error::Error>> {
        options = options.proxy(format!("http://{}:{}", self.entry_ip, self.entry_port));
        Ok(crate::curl::run_curl(url, options).await?)
    }

    /// Test a request to the local HTTP/HTTPS server
    pub async fn test_local_server(
        &self,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let url = self.local_url(path, insecure)?;
        let options = self.request_options(insecure, 30);

        let output = crate::curl::run_curl(&url, options).await?;

        assert!(
            output.status.success(),
            "curl failed with exit code: {:?}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );

        Ok(output.stdout)
    }

    /// Get the entry IP for the proxy chain
    pub fn entry_ip(&self) -> &str {
        &self.entry_ip
    }

    /// Get the entry port for the proxy chain
    pub fn entry_port(&self) -> u16 {
        self.entry_port
    }

    /// Get the local server port if configured
    pub fn local_server_port(&self) -> Option<u16> {
        self.local_server_port
    }

    /// Get the local server IP if configured
    pub fn local_server_ip(&self) -> Option<&str> {
        self.local_server_ip.as_deref()
    }

    /// Get the TUN interface name if configured
    pub fn tun_interface(&self) -> Option<&str> {
        self.tun_interface.as_deref()
    }

    /// Get the TUN virtual server IP if configured
    pub fn tun_virtual_server_ip(&self) -> Option<&str> {
        self.tun_virtual_server_ip.as_deref()
    }

    /// Check if this fixture uses TUN as entry point
    pub fn is_tun_entry(&self) -> bool {
        self.tun_interface.is_some()
    }
}

impl BuiltFixture {
    pub(super) fn local_url(
        &self,
        path: &str,
        insecure: bool,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let ip = self
            .local_server_ip
            .as_ref()
            .ok_or("No local server configured")?;
        let port = self.local_server_port.ok_or("No local server configured")?;

        let protocol = if insecure { "https" } else { "http" };
        let host = if ip.contains(':') {
            format!("[{ip}]")
        } else {
            ip.clone()
        };
        let url = format!("{protocol}://{host}:{port}{path}");
        Ok(url)
    }
    pub(super) fn request_options(
        &self,
        insecure: bool,
        timeout_secs: u32,
    ) -> crate::curl::CurlOptions {
        let mut options = crate::curl::CurlOptions::new()
            .proxy(format!("http://{}:{}", self.entry_ip, self.entry_port))
            .fail_on_http_error(true)
            .timeout(timeout_secs);

        if insecure {
            options = options.insecure(true);

            // Force TLS 1.2 if using TLS 1.2 local server
            if let Some(LocalServerProtocol::HttpsTls12) = self.local_server_protocol {
                options = options.tls_version("1.2").tls_max_version("1.2");
            }

            // Force TLS 1.3 if using TLS 1.3 local server
            if let Some(LocalServerProtocol::HttpsTls13) = self.local_server_protocol {
                options = options.tls_version("1.3").tls_max_version("1.3");
            }
        }
        options
    }
}
