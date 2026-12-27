use super::*;

impl ProxyTestFixture {
    /// Add a blazecore Shadowsocks server
    pub fn with_blazecore_shadowsocks_server(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreShadowsocksServer {
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a blazecore Shadowsocks client
    pub fn with_blazecore_shadowsocks_client(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreShadowsocksClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Shadowsocks server
    pub fn with_singbox_shadowsocks_server(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxShadowsocksServer {
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Shadowsocks client
    pub fn with_singbox_shadowsocks_client(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxShadowsocksClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Shadowsocks client with UDP-over-TCP enabled
    pub fn with_singbox_shadowsocks_uot_client(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
        uot_version: u8,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxShadowsocksUotClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
                password: password.to_string(),
                uot_version,
            },
        );
        self
    }

    /// Add a blazecore Snell server
    pub fn with_blazecore_snell_server(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreSnellServer {
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a blazecore Snell client
    pub fn with_blazecore_snell_client(
        mut self,
        cipher: ShadowsocksCipher,
        password: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreSnellClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a blazecore AnyTLS server
    pub fn with_blazecore_anytls_server(self) -> Self {
        self.with_blazecore_anytls_server_with_params("testpassword123", "test.anytls.local")
    }

    /// Add a blazecore AnyTLS server with custom password and SNI
    pub fn with_blazecore_anytls_server_with_params(mut self, password: &str, sni: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreAnyTlsServer {
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a sing-box AnyTLS client (connects to next proxy in chain automatically)
    pub fn with_singbox_anytls_client(self) -> Self {
        self.with_singbox_anytls_client_with_params("testpassword123", "test.anytls.local")
    }

    /// Add a sing-box AnyTLS client with custom password and SNI
    pub fn with_singbox_anytls_client_with_params(mut self, password: &str, sni: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxAnyTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a blazecore AnyTLS client (connects to next proxy in chain automatically)
    pub fn with_blazecore_anytls_client(self) -> Self {
        self.with_blazecore_anytls_client_with_params("testpassword123", "test.anytls.local")
    }

    /// Add a blazecore AnyTLS client with custom password and SNI
    pub fn with_blazecore_anytls_client_with_params(mut self, password: &str, sni: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreAnyTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a sing-box AnyTLS server with default password/sni (matches with_blazecore_anytls_client)
    pub fn with_singbox_anytls_server(self) -> Self {
        self.with_singbox_anytls_server_with_params("testpassword123", "test.anytls.local")
    }

    /// Add a sing-box AnyTLS server with custom password/sni
    pub fn with_singbox_anytls_server_with_params(mut self, password: &str, sni: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxAnyTlsServer {
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }
}
