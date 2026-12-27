use super::*;

impl ProxyTestFixture {
    // ==================== Local Test Servers ====================

    /// Add a local HTTP test server as final destination
    pub fn with_local_http_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.local_server = Some(LocalServerConfig {
            ip,
            port,
            protocol: LocalServerProtocol::Http,
        });
        self
    }

    pub fn with_local_http_server_on_localhost(mut self) -> Self {
        let (ip, port) = self.ports.get_localhost_listener_port();
        self.local_server = Some(LocalServerConfig {
            ip,
            port,
            protocol: LocalServerProtocol::Http,
        });
        self
    }

    pub fn with_local_http_server_ipv6(mut self) -> Self {
        let (ip, port) = self.ports.get_ipv6_listener_port();
        self.local_server = Some(LocalServerConfig {
            ip,
            port,
            protocol: LocalServerProtocol::Http,
        });
        self
    }

    /// Add a local HTTPS/TLS1.3 test server as final destination
    pub fn with_local_https_tls13_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.local_server = Some(LocalServerConfig {
            ip,
            port,
            protocol: LocalServerProtocol::HttpsTls13,
        });
        self
    }

    /// Add a local HTTPS/TLS1.2 test server as final destination
    pub fn with_local_https_tls12_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.local_server = Some(LocalServerConfig {
            ip,
            port,
            protocol: LocalServerProtocol::HttpsTls12,
        });
        self
    }

    pub async fn test_local_http(
        self,
        response_size: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fixture = self.with_local_http_server().build().await?;
        let body = fixture
            .test_local_server(&format!("/bytes/{response_size}"), false)
            .await?;
        if body != vec![b'X'; response_size] {
            return Err(format!(
                "local HTTP response did not match {response_size} expected bytes"
            )
            .into());
        }
        Ok(())
    }

    pub async fn test_local_http_hostname(
        self,
        response_size: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fixture = self.with_local_http_server_on_localhost().build().await?;
        let url = format!(
            "http://localhost:{}/bytes/{response_size}",
            fixture.local_server_port().unwrap()
        );
        let output = fixture
            .test_http_with_options(
                &url,
                crate::curl::CurlOptions::new()
                    .timeout(30)
                    .fail_on_http_error(true),
            )
            .await?;
        Self::check_local_response(output, response_size)
    }

    fn check_local_response(
        output: std::process::Output,
        response_size: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !output.status.success() {
            return Err(format!(
                "curl failed with exit code {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        if output.stdout != vec![b'X'; response_size] {
            return Err(format!(
                "local HTTP response did not match {response_size} expected bytes"
            )
            .into());
        }
        Ok(())
    }

    pub async fn test_local_https_tls13(
        self,
        response_size: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fixture = self.with_local_https_tls13_server().build().await?;
        let body = fixture
            .test_local_server(&format!("/bytes/{response_size}"), true)
            .await?;
        if body != vec![b'X'; response_size] {
            return Err(format!(
                "local HTTPS response did not match {response_size} expected bytes"
            )
            .into());
        }
        Ok(())
    }
}
