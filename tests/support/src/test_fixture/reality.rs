use super::*;

impl ProxyTestFixture {
    /// Add a blazecore REALITY+VLESS server
    pub fn with_blazecore_reality_vless_server(self) -> Self {
        self.with_blazecore_reality_vless_server_for_dest(
            "www.cloudflare.com",
            "www.cloudflare.com:443",
        )
    }

    pub fn with_blazecore_reality_vless_server_for_dest(
        mut self,
        server_name: &str,
        dest: &str,
    ) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: server_name.to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: dest.to_string(),
            inner_protocol: RealityInnerProtocol::Vless,
        };

        self.push_proxy(ip, port, ProxyType::BlazeCoreRealityServer { config });
        self
    }

    /// Add a blazecore REALITY+Trojan server
    pub fn with_blazecore_reality_trojan_server(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: "www.google.com".to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: "www.google.com:443".to_string(),
            inner_protocol: RealityInnerProtocol::Trojan {
                password: password.to_string(),
            },
        };

        self.push_proxy(ip, port, ProxyType::BlazeCoreRealityServer { config });
        self
    }

    /// Add a sing-box REALITY+VLESS client (connects to next proxy in chain automatically)
    pub fn with_singbox_reality_vless_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();

        // Placeholder config - will be populated during wire_proxy_chain
        let config = placeholder(RealityInnerProtocol::Vless);

        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxRealityVlessClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                config,
            },
        );
        self
    }

    /// Add a sing-box REALITY+Trojan client (connects to next proxy in chain automatically)
    pub fn with_singbox_reality_trojan_client(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();

        // Placeholder config - will be populated during wire_proxy_chain
        let config = placeholder(RealityInnerProtocol::Trojan {
            password: password.to_string(),
        });

        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxRealityTrojanClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                config,
            },
        );
        self
    }

    /// Add a sing-box REALITY+VLESS server
    pub fn with_singbox_reality_vless_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: "www.cloudflare.com".to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: "www.cloudflare.com:443".to_string(),
            inner_protocol: RealityInnerProtocol::Vless,
        };

        self.push_proxy(ip, port, ProxyType::SingboxRealityVlessServer { config });
        self
    }

    /// Add a sing-box REALITY+Trojan server
    pub fn with_singbox_reality_trojan_server(mut self, password: &str) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: "www.google.com".to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: "www.google.com:443".to_string(),
            inner_protocol: RealityInnerProtocol::Trojan {
                password: password.to_string(),
            },
        };

        self.push_proxy(ip, port, ProxyType::SingboxRealityTrojanServer { config });
        self
    }

    /// Add a blazecore REALITY client (connects to next proxy in chain automatically)
    pub fn with_blazecore_reality_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();

        // Placeholder config - will be populated during wire_proxy_chain
        let config = placeholder(RealityInnerProtocol::Vless);

        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreRealityClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                config,
            },
        );
        self
    }

    /// Add a blazecore REALITY+Vision server
    pub fn with_blazecore_reality_vision_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: "www.cloudflare.com".to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: "www.cloudflare.com:443".to_string(),
            inner_protocol: RealityInnerProtocol::VlessVision,
        };

        self.push_proxy(ip, port, ProxyType::BlazeCoreRealityVisionServer { config });
        self
    }

    /// Add a blazecore REALITY+Vision client (connects to next proxy in chain automatically)
    pub fn with_blazecore_reality_vision_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();

        // Placeholder config - will be populated during wire_proxy_chain
        let config = placeholder(RealityInnerProtocol::VlessVision);

        self.push_proxy(
            ip,
            port,
            ProxyType::BlazeCoreRealityVisionClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                config,
            },
        );
        self
    }

    /// Add a sing-box REALITY+Vision server
    pub fn with_singbox_reality_vision_server(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();
        let (private_key, public_key) = generate_reality_keypair();

        let config = RealityConfig {
            private_key,
            public_key,
            server_name: "www.cloudflare.com".to_string(),
            short_id: "0123456789abcdef".to_string(),
            dest: "www.cloudflare.com:443".to_string(),
            inner_protocol: RealityInnerProtocol::VlessVision,
        };

        self.push_proxy(ip, port, ProxyType::SingboxRealityVisionServer { config });
        self
    }

    /// Add a sing-box REALITY+Vision client (connects to next proxy in chain automatically)
    pub fn with_singbox_reality_vision_client(mut self) -> Self {
        let (ip, port) = self.ports.get_listener_port();

        // Placeholder config - will be populated during wire_proxy_chain
        let config = placeholder(RealityInnerProtocol::VlessVision);

        self.push_proxy(
            ip,
            port,
            ProxyType::SingboxRealityVisionClient {
                upstream_ip: String::new(),
                upstream_port: 0,
                config,
            },
        );
        self
    }
}

fn placeholder(inner_protocol: RealityInnerProtocol) -> RealityConfig {
    let public_key = match &inner_protocol {
        RealityInnerProtocol::Trojan { password } => password.clone(),
        _ => String::new(),
    };
    RealityConfig {
        private_key: String::new(),
        public_key,
        server_name: String::new(),
        short_id: String::new(),
        dest: String::new(),
        inner_protocol,
    }
}
