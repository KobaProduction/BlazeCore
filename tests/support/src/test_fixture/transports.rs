use super::*;

impl ProxyTestFixture {
    /// Add a blazecore ShadowTLS server with local TLS handshake
    pub fn with_blazecore_shadowtls_local_server(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreShadowTlsLocalServer {
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a blazecore ShadowTLS server with remote TLS handshake
    pub fn with_blazecore_shadowtls_remote_server(
        self,
        password: &str,
        handshake_server: &str,
    ) -> Self {
        self.with_blazecore_shadowtls_remote_server_at(
            password,
            handshake_server,
            &format!("{handshake_server}:443"),
        )
    }

    /// Add a blazecore ShadowTLS server for `server_name` that relays its handshake to
    /// `handshake_address`
    pub fn with_blazecore_shadowtls_remote_server_at(
        mut self,
        password: &str,
        server_name: &str,
        handshake_address: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreShadowTlsRemoteServer {
                password: password.to_string(),
                server_name: server_name.to_string(),
                handshake_address: handshake_address.to_string(),
            },
        );
        self
    }

    /// Add a blazecore ShadowTLS client
    pub fn with_blazecore_shadowtls_client(mut self, password: &str, sni: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreShadowTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
                sni: sni.to_string(),
            },
        );
        self
    }

    /// Add a sing-box ShadowTLS server (with VLESS inner protocol) that relays its handshake
    /// to `handshake_server:handshake_port`
    pub fn with_singbox_shadowtls_server(
        mut self,
        password: &str,
        handshake_server: &str,
        handshake_port: u16,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxShadowTlsServer {
                password: password.to_string(),
                handshake_server: handshake_server.to_string(),
                handshake_port,
            },
        );
        self
    }

    /// Add a sing-box ShadowTLS client that verifies the handshake against
    /// `certificate_path`
    pub fn with_singbox_shadowtls_client(
        mut self,
        password: &str,
        server_name: &str,
        certificate_path: &Path,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxShadowTlsClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
                server_name: server_name.to_string(),
                certificate_path: certificate_path.display().to_string(),
            },
        );
        self
    }

    // ==================== Hysteria2 (QUIC-based) ====================

    /// Add a blazecore Hysteria2 server with default password
    pub fn with_blazecore_hysteria2_server(self) -> Self {
        self.with_blazecore_hysteria2_server_with_password("test_hysteria2_password")
    }

    /// Add a blazecore Hysteria2 server with custom password
    pub fn with_blazecore_hysteria2_server_with_password(mut self, password: &str) -> Self {
        // Use get_quic_listener_port() for QUIC-based servers (UDP, not TCP)
        let (ip, port) = self.ports.get_quic_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreHysteria2Server {
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Hysteria2 client with default password
    pub fn with_singbox_hysteria2_client(self) -> Self {
        self.with_singbox_hysteria2_client_with_password("test_hysteria2_password")
    }

    /// Add a sing-box Hysteria2 client with custom password
    pub fn with_singbox_hysteria2_client_with_password(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxHysteria2Client {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box Hysteria2 server with default password
    pub fn with_singbox_hysteria2_server(self) -> Self {
        self.with_singbox_hysteria2_server_with_password("test_hysteria2_password")
    }

    /// Add a sing-box Hysteria2 server with custom password
    pub fn with_singbox_hysteria2_server_with_password(mut self, password: &str) -> Self {
        // Use get_quic_listener_port() for QUIC-based servers (UDP, not TCP)
        let (ip, port) = self.ports.get_quic_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxHysteria2Server {
                password: password.to_string(),
            },
        );
        self
    }

    // ==================== TUIC v5 (QUIC-based) ====================

    /// Add a blazecore TUIC v5 server with default password
    pub fn with_blazecore_tuic_server(self) -> Self {
        self.with_blazecore_tuic_server_with_password("test_tuic_password")
    }

    /// Add a blazecore TUIC v5 server with custom password
    pub fn with_blazecore_tuic_server_with_password(mut self, password: &str) -> Self {
        // Use get_quic_listener_port() for QUIC-based servers (UDP, not TCP)
        let (ip, port) = self.ports.get_quic_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreTuicServer {
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box TUIC v5 client with default password
    pub fn with_singbox_tuic_client(self) -> Self {
        self.with_singbox_tuic_client_with_password("test_tuic_password")
    }

    /// Add a sing-box TUIC v5 client with custom password
    pub fn with_singbox_tuic_client_with_password(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxTuicClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                password: password.to_string(),
            },
        );
        self
    }

    /// Add a sing-box TUIC v5 server with default password
    pub fn with_singbox_tuic_server(self) -> Self {
        self.with_singbox_tuic_server_with_password("test_tuic_password")
    }

    /// Add a sing-box TUIC v5 server with custom password
    pub fn with_singbox_tuic_server_with_password(mut self, password: &str) -> Self {
        // Use get_quic_listener_port() for QUIC-based servers (UDP, not TCP)
        let (ip, port) = self.ports.get_quic_listener_port();
        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxTuicServer {
                password: password.to_string(),
            },
        );
        self
    }
}
