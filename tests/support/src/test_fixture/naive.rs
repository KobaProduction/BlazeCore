use super::*;

impl ProxyTestFixture {
    // ========================================================================
    // NaiveProxy methods
    // ========================================================================

    /// Add a blazecore NaiveProxy server with default credentials
    pub fn with_blazecore_naiveproxy_server(self) -> Self {
        self.with_blazecore_naiveproxy_server_with_params(
            "naiveuser",
            "naivepass123",
            NAIVE_TEST_HOST,
        )
    }

    /// Add a blazecore NaiveProxy server with custom credentials
    pub fn with_blazecore_naiveproxy_server_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreNaiveProxyServer {
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
                use_system_ca: false,
                fallback: None,
            },
        );
        self
    }

    /// Add a blazecore NaiveProxy server with fallback for probe resistance
    ///
    /// The fallback must be an absolute path like "/var/www/html" for static file serving.
    /// URL-based fallback (HTTP reverse proxy) is not supported.
    pub fn with_blazecore_naiveproxy_server_with_fallback(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
        fallback: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreNaiveProxyServer {
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
                use_system_ca: false,
                fallback: Some(fallback.to_string()),
            },
        );
        self
    }

    /// Add a blazecore NaiveProxy server with system CA (for native naive client tests)
    ///
    /// This uses a CA certificate installed to the system trust store, which is
    /// required for the native naive client that doesn't support insecure mode.
    /// Must be run with sudo for the CA installation.
    pub fn with_blazecore_naiveproxy_server_system_ca(self) -> Self {
        self.with_blazecore_naiveproxy_server_system_ca_with_params(
            "naiveuser",
            "naivepass123",
            NAIVE_TEST_HOST,
        )
    }

    /// Add a blazecore NaiveProxy server with system CA and custom credentials
    pub fn with_blazecore_naiveproxy_server_system_ca_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_localhost_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreNaiveProxyServer {
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
                use_system_ca: true,
                fallback: None,
            },
        );
        self
    }

    /// Add a blazecore NaiveProxy client with default credentials
    pub fn with_blazecore_naiveproxy_client(self) -> Self {
        self.with_blazecore_naiveproxy_client_with_params(
            "naiveuser",
            "naivepass123",
            NAIVE_TEST_HOST,
        )
    }

    /// Add a blazecore NaiveProxy client with custom credentials
    pub fn with_blazecore_naiveproxy_client_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreNaiveProxyClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Naive server with default credentials
    pub fn with_singbox_naive_server(self) -> Self {
        self.with_singbox_naive_server_with_params("naiveuser", "naivepass123", NAIVE_TEST_HOST)
    }

    /// Add a sing-box Naive server with custom credentials
    pub fn with_singbox_naive_server_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxNaiveServer {
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Naive client with default credentials
    pub fn with_singbox_naive_client(self) -> Self {
        self.with_singbox_naive_client_with_params("naiveuser", "naivepass123", NAIVE_TEST_HOST)
    }

    /// Add a sing-box Naive client with custom credentials
    pub fn with_singbox_naive_client_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxNaiveClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a native NaiveProxy caddy server (forwardproxy) with default credentials
    pub fn with_naive_caddy_server(self) -> Self {
        self.with_naive_caddy_server_with_params("naiveuser", "naivepass123", NAIVE_TEST_HOST)
    }

    /// Add a native NaiveProxy caddy server (forwardproxy) with custom credentials
    pub fn with_naive_caddy_server_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = if self.uses_chromium_naive_client() {
            self.ports.get_localhost_listener_port()
        } else {
            self.ports.get_listener_port()
        };
        self.push_proxy(
            ip,
            port,
            ProxyType::NaiveProxyCaddyServer {
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a native NaiveProxy client with default credentials
    pub fn with_naive_client(self) -> Self {
        self.with_naive_client_with_params("naiveuser", "naivepass123", NAIVE_TEST_HOST)
    }

    /// Add a native NaiveProxy client with custom credentials
    pub fn with_naive_client_with_params(
        mut self,
        username: &str,
        password: &str,
        sni: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::NaiveProxyClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                username: username.to_string(),
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }
}
