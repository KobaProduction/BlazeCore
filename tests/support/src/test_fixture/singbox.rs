use super::*;

impl ProxyTestFixture {
    /// Add a sing-box HTTP proxy (routes to next proxy in chain automatically)
    pub fn with_singbox_http_proxy(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxHttpProxy {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a sing-box VLESS+Vision client (connects to next proxy in chain automatically)
    pub fn with_singbox_vision_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxVisionClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a sing-box VLESS+Vision server
    pub fn with_singbox_vision_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxVisionServer);
        self
    }

    /// Add a sing-box VMess server (no TLS)
    pub fn with_singbox_vmess_server(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxVmessServer { cipher });
        self
    }

    /// Add a sing-box VMess+TLS server
    pub fn with_singbox_vmess_tls_server(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxVmessTlsServer { cipher });
        self
    }

    /// Add a sing-box VMess client (no TLS)
    pub fn with_singbox_vmess_client(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxVmessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
            },
        );
        self
    }

    /// Add a sing-box VMess+TLS client
    pub fn with_singbox_vmess_tls_client(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxVmessTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
            },
        );
        self
    }

    /// Add a sing-box SOCKS server
    pub fn with_singbox_socks_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxSocksServer);
        self
    }

    /// Add a sing-box SOCKS client
    pub fn with_singbox_socks_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxSocksClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }
}
