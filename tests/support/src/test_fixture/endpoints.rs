use super::*;

impl ProxyTestFixture {
    /// Add a blazecore VLESS+Vision server (TLS with vision flag on tls_targets)
    pub fn with_blazecore_vision_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreTlsVisionServer);
        self
    }

    /// Add a blazecore VLESS+Vision client (connects to next proxy in chain automatically)
    pub fn with_blazecore_vision_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreTlsVisionClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a blazecore VLESS server (no TLS, no Vision)
    pub fn with_blazecore_vless_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreVlessServer);
        self
    }

    /// Add a blazecore VLESS client (no TLS, no Vision)
    pub fn with_blazecore_vless_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreVlessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a sing-box VLESS server (no TLS, no Vision)
    pub fn with_singbox_vless_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxVlessServer);
        self
    }

    /// Add a sing-box VLESS client (no TLS, no Vision)
    pub fn with_singbox_vless_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxVlessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a blazecore VLESS+TLS server (TLS with sni_targets, no Vision)
    pub fn with_blazecore_vless_tls_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreVlessTlsServer);
        self
    }

    /// Add a blazecore VLESS+TLS client (TLS with sni_hostname, no Vision)
    pub fn with_blazecore_vless_tls_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreVlessTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a sing-box VLESS+TLS server (TLS without Vision)
    pub fn with_singbox_vless_tls_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::SingboxVlessTlsServer);
        self
    }

    /// Add a sing-box VLESS+TLS client (TLS without Vision)
    pub fn with_singbox_vless_tls_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxVlessTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a sing-box VLESS+TLS client with h2mux multiplexing enabled
    pub fn with_singbox_h2mux_vless_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxH2muxVlessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a blazecore VLESS+TLS client with h2mux multiplexing enabled
    pub fn with_blazecore_h2mux_vless_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreH2muxVlessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a blazecore VMess server (no TLS)
    pub fn with_blazecore_vmess_server(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreVmessServer { cipher });
        self
    }

    /// Add a blazecore VMess+TLS server
    pub fn with_blazecore_vmess_tls_server(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreVmessTlsServer { cipher });
        self
    }

    /// Add a blazecore VMess client (no TLS)
    pub fn with_blazecore_vmess_client(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreVmessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
            },
        );
        self
    }

    /// Add a blazecore VMess+TLS client
    pub fn with_blazecore_vmess_tls_client(mut self, cipher: VmessCipher) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreVmessTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                cipher,
            },
        );
        self
    }

    /// Add a blazecore SOCKS server
    pub fn with_blazecore_socks_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreSocksServer);
        self
    }

    /// Add a blazecore SOCKS client
    pub fn with_blazecore_socks_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreSocksClient {
                upstream_ip: String::new(),
                upstream_port: 0,
            },
        );
        self
    }

    /// Add a TUN entry point (uses TUN device + netstack-smoltcp).
    ///
    /// This creates a TUN network interface that captures all IP traffic.
    /// Traffic is processed by netstack-smoltcp and either forwarded directly
    /// to the destination or through subsequent proxies in the chain.
    ///
    /// **Requires root privileges** on Linux to create TUN devices.
    ///
    /// The TUN entry uses a unique subnet (10.200.X.0/24) where X is based on
    /// a counter to avoid conflicts with concurrent tests.
    pub fn with_tun_entry(mut self) -> Self {
        // Generate a unique subnet for this TUN device
        static TUN_COUNTER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);
        let subnet_id = TUN_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        let tun_name = format!("blazecore_tun{}", subnet_id);
        let tun_ip = format!("10.200.{}.1", subnet_id);
        let virtual_server_ip = format!("10.200.{}.2", subnet_id);

        // TUN entry is always the first entry point
        assert!(
            self.proxies.is_empty()
                || !matches!(self.proxies[0].proxy_type, ProxyType::TunEntry { .. }),
            "Only one TUN entry is allowed per fixture"
        );
        self.insert_tun(tun_name, tun_ip, virtual_server_ip);

        self
    }

    fn insert_tun(&mut self, tun_name: String, tun_ip: String, virtual_server_ip: String) {
        // Port is not used for TUN (it's a network interface, not a TCP listener)
        // but we still track it for consistency with the proxy chain
        self.proxies.insert(
            0,
            ProxyConfig {
                ip: tun_ip.clone(),
                proxy_type: ProxyType::TunEntry {
                    tun_name,
                    tun_ip,
                    virtual_server_ip,
                },
                port: 0, // Not applicable for TUN
                role: ProxyRole::Entry,
            },
        );
    }

    /// Add a blazecore HTTP proxy
    pub fn with_blazecore_http_proxy(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(ip, port, ProxyType::BlazeCoreHttpProxy);
        self
    }
}
