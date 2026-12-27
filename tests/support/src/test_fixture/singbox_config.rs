use super::*;
mod transports;
mod vless;

impl ProxyTestFixture {
    /// Generate sing-box config for a single sing-box proxy
    pub(super) fn generate_singbox_config(
        &mut self,
        proxy: &ProxyConfig,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        Renderer {
            proxy,
            fixture: self,
        }
        .render()
    }
}

struct Renderer<'a> {
    proxy: &'a ProxyConfig,
    fixture: &'a mut ProxyTestFixture,
}
impl Renderer<'_> {
    const RENDERERS: [RenderStep<Self>; 29] = [
        Self::http_vision,
        Self::vision_server,
        Self::vless,
        Self::tls_server,
        Self::tls_clients,
        Self::vmess_server,
        Self::vmess_tls_server,
        Self::vmess_client,
        Self::vmess_tls_client,
        Self::socks,
        Self::reality_client,
        Self::trojan_client,
        Self::reality_server,
        Self::trojan_server,
        Self::vision_client_reality,
        Self::vision_server_reality,
        Self::shadow_server,
        Self::shadow_client,
        Self::shadowsocks_server,
        Self::shadowsocks_client,
        Self::uot,
        Self::any_tls_client,
        Self::any_tls_server,
        Self::naive_server,
        Self::naive_client,
        Self::hysteria2_client,
        Self::hysteria2_server,
        Self::tuic_client,
        Self::tuic_server,
    ];
    fn render(&mut self) -> Rendered {
        for render in Self::RENDERERS {
            if let Some(value) = render(self)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    fn reality_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityVlessClient {
            upstream_ip,
            upstream_port,
            config,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/singbox/reality_vless_client.json.in"),
            proxy.ip,
            proxy.port,
            upstream_ip,
            upstream_port,
            TEST_UUID,
            config.server_name,
            config.public_key,
            config.short_id
        )))
    }
    fn trojan_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityTrojanClient {
            upstream_ip,
            upstream_port,
            config,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        trojan_client_config(config, (upstream_ip, upstream_port), proxy)
    }

    fn reality_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityVlessServer { config } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/singbox/reality_vless_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            config.server_name,
            config.dest.split(':').next().unwrap_or(&config.dest),
            config.private_key,
            config.short_id
        )))
    }
    fn trojan_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityTrojanServer { config } = &proxy.proxy_type else {
            return Ok(None);
        };
        let password = match &config.inner_protocol {
            RealityInnerProtocol::Trojan { password } => password,
            _ => "",
        };
        Ok(Some(format!(
            include_str!("templates/singbox/reality_trojan_server.json.in"),
            proxy.ip,
            proxy.port,
            password,
            config.server_name,
            config.dest.split(':').next().unwrap_or(&config.dest),
            config.private_key,
            config.short_id
        )))
    }
    fn vision_client_reality(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityVisionClient {
            upstream_ip,
            upstream_port,
            config,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/singbox/reality_vision_client.json.in"),
            proxy.ip,
            proxy.port,
            upstream_ip,
            upstream_port,
            TEST_UUID,
            config.server_name,
            config.public_key,
            config.short_id
        )))
    }
    fn vision_server_reality(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxRealityVisionServer { config } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("templates/singbox/reality_vision_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            config.server_name,
            config.dest.split(':').next().unwrap_or(&config.dest),
            config.private_key,
            config.short_id
        )))
    }

    fn naive_server(&mut self) -> Rendered {
        let proxy = self.proxy; // NaiveProxy server (sing-box)
        let ProxyType::SingboxNaiveServer {
            username,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        let (cert, key) = self.fixture.naive_server_certificate(sni)?;
        let cfg = naive_server_config(proxy, (username, password), sni, &cert, &key);
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    fn naive_client(&mut self) -> Rendered {
        let proxy = self.proxy; // NaiveProxy client (sing-box) - note: requires libcronet
        // cronet uses system CA trust store, no insecure option available
        let ProxyType::SingboxNaiveClient {
            upstream_ip,
            upstream_port,
            username,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        naive_client_config(proxy, (upstream_ip, upstream_port), username, password, sni)
    }
}

fn trojan_client_config(
    config: &RealityConfig,
    (upstream_ip, upstream_port): (&str, &u16),
    proxy: &ProxyConfig,
) -> Rendered {
    let password = match &config.inner_protocol {
        RealityInnerProtocol::Trojan { password } => password,
        _ => "",
    };
    Ok(Some(format!(
        include_str!("templates/singbox/reality_trojan_client.json.in"),
        proxy.ip,
        proxy.port,
        upstream_ip,
        upstream_port,
        password,
        config.server_name,
        config.public_key,
        config.short_id
    )))
}

fn shadow_client_config(
    proxy: &ProxyConfig,
    (upstream_ip, upstream_port): (&str, &u16),
    password: &str,
    server_name: &str,
    certificate_path: &str,
) -> Rendered {
    Ok(Some(format!(
        include_str!("templates/singbox/shadow_tls_client.json.in"),
        proxy.ip,
        proxy.port,
        TEST_UUID,
        upstream_ip,
        upstream_port,
        password,
        server_name,
        serde_json::to_string(certificate_path).unwrap()
    )))
}

fn uot_config(
    proxy: &ProxyConfig,
    (upstream_ip, upstream_port): (&str, &u16),
    cipher: &ShadowsocksCipher,
    password: &str,
    uot_version: &u8,
) -> Rendered {
    Ok(Some(format!(
        include_str!("templates/singbox/shadowsocks_uot_client.json.in"),
        proxy.port,
        proxy.port % 256,
        upstream_ip,
        upstream_port,
        cipher.singbox_method(),
        password,
        uot_version
    )))
}

fn naive_client_config(
    proxy: &ProxyConfig,
    (upstream_ip, upstream_port): (&str, &u16),
    username: &str,
    password: &str,
    sni: &str,
) -> Rendered {
    let dns = singbox_fixture_hosts(sni, upstream_ip);
    Ok(Some(format!(
        include_str!("templates/singbox/naive_client.json.in"),
        proxy.ip,
        proxy.port,
        upstream_ip,
        upstream_port,
        username,
        password,
        sni,
        dns = dns
    )))
}

fn naive_server_config(
    proxy: &ProxyConfig,
    (username, password): (&str, &str),
    sni: &str,
    cert: &tempfile::TempPath,
    key: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("templates/singbox/naive_server.json.in"),
        proxy.ip,
        proxy.port,
        username,
        password,
        sni,
        AsRef::<Path>::as_ref(cert).to_str().unwrap(),
        AsRef::<Path>::as_ref(key).to_str().unwrap()
    )
}
