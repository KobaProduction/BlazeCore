use super::*;

impl Renderer<'_> {
    pub(super) fn socks(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::SingboxSocksServer => Some(format!(
                include_str!("../templates/singbox/socks_server.json.in"),
                proxy.ip, proxy.port
            )),
            ProxyType::SingboxSocksClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/singbox/socks_client.json.in"),
                proxy.ip, proxy.port, upstream_ip, upstream_port
            )),
            _ => None,
        })
    }

    pub(super) fn shadow_server(&mut self) -> Rendered {
        let proxy = self.proxy; // The detour uses the inbound tag. Port zero lets the OS allocate
        // the unused loopback listener atomically when sing-box binds it.
        let ProxyType::SingboxShadowTlsServer {
            password,
            handshake_server,
            handshake_port,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/shadow_tls_server.json.in"),
            proxy.ip, proxy.port, password, handshake_server, handshake_port, TEST_UUID
        )))
    }

    pub(super) fn shadow_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxShadowTlsClient {
            upstream_ip,
            upstream_port,
            password,
            server_name,
            certificate_path,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        shadow_client_config(
            proxy,
            (upstream_ip, upstream_port),
            password,
            server_name,
            certificate_path,
        )
    }

    pub(super) fn uot(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxShadowsocksUotClient {
            upstream_ip,
            upstream_port,
            cipher,
            password,
            uot_version,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        uot_config(
            proxy,
            (upstream_ip, upstream_port),
            cipher,
            password,
            uot_version,
        )
    }

    pub(super) fn hysteria2_server(&mut self) -> Rendered {
        let proxy = self.proxy; // Hysteria2 server (sing-box)
        let ProxyType::SingboxHysteria2Server { password } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/hysteria2_server.json.in"),
            proxy.ip,
            proxy.port,
            password,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn hysteria2_client(&mut self) -> Rendered {
        let proxy = self.proxy; // Hysteria2 client (sing-box connects to blazecore Hysteria2 server)
        let ProxyType::SingboxHysteria2Client {
            upstream_ip,
            upstream_port,
            password,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/hysteria2_client.json.in"),
            proxy.ip, proxy.port, upstream_ip, upstream_port, password
        )))
    }

    pub(super) fn tuic_server(&mut self) -> Rendered {
        let proxy = self.proxy; // TUIC v5 server (sing-box)
        let ProxyType::SingboxTuicServer { password } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/tuic_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            password,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn tuic_client(&mut self) -> Rendered {
        let proxy = self.proxy; // TUIC v5 client (sing-box connects to blazecore TUIC server)
        let ProxyType::SingboxTuicClient {
            upstream_ip,
            upstream_port,
            password,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/tuic_client.json.in"),
            proxy.ip, proxy.port, upstream_ip, upstream_port, TEST_UUID, password
        )))
    }

    pub(super) fn any_tls_server(&mut self) -> Rendered {
        let proxy = self.proxy; // AnyTLS server (sing-box)
        let ProxyType::SingboxAnyTlsServer { password, sni } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/any_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            password,
            sni,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn any_tls_client(&mut self) -> Rendered {
        let proxy = self.proxy; // AnyTLS client (sing-box)
        let ProxyType::SingboxAnyTlsClient {
            upstream_ip,
            upstream_port,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/any_tls_client.json.in"),
            proxy.ip, proxy.port, upstream_ip, upstream_port, password, sni
        )))
    }

    pub(super) fn shadowsocks_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxShadowsocksServer { cipher, password } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/shadowsocks_server.json.in"),
            proxy.ip,
            proxy.port,
            cipher.singbox_method(),
            password
        )))
    }

    pub(super) fn shadowsocks_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxShadowsocksClient {
            upstream_ip,
            upstream_port,
            cipher,
            password,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/shadowsocks_client.json.in"),
            proxy.ip,
            proxy.port,
            upstream_ip,
            upstream_port,
            cipher.singbox_method(),
            password
        )))
    }
}
