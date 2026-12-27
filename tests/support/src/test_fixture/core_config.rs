use super::*;
mod transports;
mod vless;

impl ProxyTestFixture {
    /// Generate blazecore config for all blazecore proxies
    pub(super) fn generate_blazecore_configs(
        &mut self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut configs = Vec::new();
        for proxy in &self.proxies {
            let mut renderer = Renderer {
                proxy,
                certs: &mut self.certs,
            };
            if let Some(config) = renderer.render()? {
                configs.push(config);
            }
        }
        Ok(configs)
    }
}

struct Renderer<'a> {
    proxy: &'a ProxyConfig,
    certs: &'a mut Vec<(tempfile::TempPath, tempfile::TempPath)>,
}
impl Renderer<'_> {
    const RENDERERS: [RenderStep<Self>; 27] = [
        Self::vision_server,
        Self::vision_client,
        Self::vless,
        Self::tls_server,
        Self::tls_client,
        Self::vmess_server,
        Self::vmess_tls_server,
        Self::vmess_client,
        Self::vmess_tls_client,
        Self::web,
        Self::reality_server,
        Self::reality_client,
        Self::vision_relay,
        Self::vision_outbound,
        Self::shadow_local,
        Self::shadow_tls_remote_server,
        Self::shadow_tls_client,
        Self::shadowsocks_server,
        Self::shadowsocks_client,
        Self::snell_server,
        Self::snell_client,
        Self::any_tls_server,
        Self::any_tls_client,
        Self::naive_server,
        Self::naive_client,
        Self::hysteria2,
        Self::tuic,
    ];
    fn render(&mut self) -> Rendered {
        for render in Self::RENDERERS {
            if let Some(value) = render(self)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    fn reality_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreRealityServer { config } = &proxy.proxy_type else {
            return Ok(None);
        };
        let protocol = reality_server_protocol(config);
        Ok(Some(crate::config::to_string(&serde_json::json!([{
            "address": format!("{}:{}", proxy.ip, proxy.port),
            "protocol": {
                "type": "tls",
                "reality_targets": {
                    (config.server_name.as_str()): {
                        "private_key": config.private_key,
                        "short_ids": [config.short_id],
                        "dest": config.dest,
                        "max_time_diff": 60000,
                        "protocol": protocol
                    }
                }
            }
        }]))?))
    }

    fn reality_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreRealityClient {
            upstream_ip,
            upstream_port,
            config,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        let inner_protocol_config = reality_client_protocol(config);
        reality_client_config(
            proxy,
            (upstream_ip, upstream_port),
            config,
            inner_protocol_config,
        )
    }

    fn vision_relay(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreRealityVisionServer { config } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/core/reality_vision_server.json.in"),
            proxy.ip,
            proxy.port,
            config.server_name,
            config.private_key,
            config.short_id,
            config.dest,
            TEST_UUID
        )))
    }
    fn vision_outbound(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreRealityVisionClient {
            upstream_ip,
            upstream_port,
            config,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/core/reality_vision_client.json.in"),
            upstream_ip,
            upstream_port,
            config.public_key,
            config.short_id,
            config.server_name,
            TEST_UUID,
            proxy.ip,
            proxy.port
        )))
    }

    fn naive_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreNaiveProxyServer {
            username,
            password,
            sni,
            use_system_ca,
            fallback,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        let (cert, key) = naive_identity(sni, use_system_ca)?;
        let protocol = naive_protocol(username, password, fallback);
        let cfg = naive_listener(proxy, sni, protocol, &cert, &key)?;
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    fn naive_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreNaiveProxyClient {
            upstream_ip,
            upstream_port,
            username,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/core/naive_proxy_client.json.in"),
            upstream_ip, upstream_port, sni, username, password, proxy.ip, proxy.port
        )))
    }
}

fn reality_server_protocol(config: &RealityConfig) -> serde_json::Value {
    match &config.inner_protocol {
        RealityInnerProtocol::Vless | RealityInnerProtocol::VlessVision => {
            serde_json::json!({"type": "vless", "user_id": TEST_UUID, "udp_enabled": false})
        }
        RealityInnerProtocol::Trojan { password } => {
            serde_json::json!({"type": "trojan", "password": password})
        }
    }
}

fn reality_client_protocol(config: &RealityConfig) -> serde_json::Value {
    // REALITY client with standalone protocol type
    match &config.inner_protocol {
        RealityInnerProtocol::Vless | RealityInnerProtocol::VlessVision => {
            serde_json::json!({"type": "vless", "user_id": TEST_UUID})
        }
        RealityInnerProtocol::Trojan { password } => {
            serde_json::json!({"type": "trojan", "password": password})
        }
    }
}

fn reality_client_config(
    proxy: &ProxyConfig,
    (upstream_ip, upstream_port): (&str, &u16),
    config: &RealityConfig,
    inner_protocol_config: serde_json::Value,
) -> Rendered {
    Ok(Some(format!(
        include_str!("templates/core/reality_client.json.in"),
        upstream_ip,
        upstream_port,
        config.public_key,
        config.short_id,
        config.server_name,
        inner_protocol_config,
        proxy.ip,
        proxy.port
    )))
}

fn naive_listener(
    proxy: &ProxyConfig,
    sni: &str,
    protocol: serde_json::Value,
    cert: &tempfile::TempPath,
    key: &tempfile::TempPath,
) -> Result<String, Box<dyn std::error::Error>> {
    let cfg = crate::config::to_string(&serde_json::json!([{
        "address": format!("{}:{}", proxy.ip, proxy.port),
        "protocol": {
            "type": "tls",
            "tls_targets": {
                (sni): {
                    "cert": AsRef::<Path>::as_ref(cert),
                    "key": AsRef::<Path>::as_ref(key),
                    "alpn_protocols": ["h2"],
                    "protocol": protocol
                }
            }
        }
    }]))?;
    Ok(cfg)
}

fn naive_protocol(username: &str, password: &str, fallback: &Option<String>) -> serde_json::Value {
    let mut protocol = serde_json::json!({
        "type": "naiveproxy",
        "users": [{"name": "testuser", "username": username, "password": password}],
    });
    if let Some(fallback) = fallback {
        protocol["fallback"] = serde_json::json!(fallback);
    }
    protocol
}

fn naive_identity(
    sni: &str,
    use_system_ca: &bool,
) -> std::io::Result<(tempfile::TempPath, tempfile::TempPath)> {
    let (cert, key) = if *use_system_ca {
        // Use CA-signed cert for native naive client compatibility
        crate::certs::generate_ca_signed_cert_files(sni)?
    } else {
        generate_test_cert()?
    };
    Ok((cert, key))
}
