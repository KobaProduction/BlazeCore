use super::*;

impl Renderer<'_> {
    pub(super) fn web(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::BlazeCoreSocksServer => Some(format!(
                include_str!("../templates/core/socks_server.json.in"),
                proxy.ip, proxy.port
            )),
            ProxyType::BlazeCoreSocksClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/core/socks_client.json.in"),
                upstream_ip, upstream_port, proxy.ip, proxy.port
            )),
            ProxyType::BlazeCoreHttpProxy => Some(format!(
                include_str!("../templates/core/http_proxy.json.in"),
                proxy.ip, proxy.port
            )),
            _ => None,
        })
    }

    pub(super) fn shadow_local(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreShadowTlsLocalServer { password } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/shadow_tls_local_server.json.in"),
            proxy.ip,
            proxy.port,
            password,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            TEST_UUID
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn shadow_tls_remote_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreShadowTlsRemoteServer {
            password,
            server_name,
            handshake_address,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/shadow_tls_remote_server.json.in"),
            proxy.ip, proxy.port, server_name, password, handshake_address, TEST_UUID
        )))
    }

    pub(super) fn shadow_tls_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreShadowTlsClient {
            upstream_ip,
            upstream_port,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/shadow_tls_client.json.in"),
            upstream_ip, upstream_port, password, sni, TEST_UUID, proxy.ip, proxy.port
        )))
    }

    pub(super) fn snell_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreSnellServer { cipher, password } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/snell_server.json.in"),
            proxy.ip,
            proxy.port,
            cipher.as_str(),
            password
        )))
    }

    pub(super) fn snell_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreSnellClient {
            upstream_ip,
            upstream_port,
            cipher,
            password,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/snell_client.json.in"),
            upstream_ip,
            upstream_port,
            cipher.as_str(),
            password,
            proxy.ip,
            proxy.port
        )))
    }

    pub(super) fn hysteria2(&mut self) -> Rendered {
        let proxy = self.proxy; // Hysteria2 server (QUIC-based)
        let ProxyType::BlazeCoreHysteria2Server { password } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/hysteria2_server.json.in"),
            proxy.ip,
            proxy.port,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            password
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn tuic(&mut self) -> Rendered {
        let proxy = self.proxy; // TUIC v5 server (QUIC-based)
        // Note: Using h3 ALPN to match sing-box client
        let ProxyType::BlazeCoreTuicServer { password } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/tuic_server.json.in"),
            proxy.ip,
            proxy.port,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            TEST_UUID,
            password
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn any_tls_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreAnyTlsServer { password, sni } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/any_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            sni,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            password,
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn any_tls_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreAnyTlsClient {
            upstream_ip,
            upstream_port,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/any_tls_client.json.in"),
            upstream_ip, upstream_port, sni, password, proxy.ip, proxy.port
        )))
    }

    pub(super) fn shadowsocks_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreShadowsocksServer { cipher, password } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/shadowsocks_server.json.in"),
            proxy.ip,
            proxy.port,
            cipher.as_str(),
            password
        )))
    }

    pub(super) fn shadowsocks_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreShadowsocksClient {
            upstream_ip,
            upstream_port,
            cipher,
            password,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/shadowsocks_client.json.in"),
            upstream_ip,
            upstream_port,
            cipher.as_str(),
            password,
            proxy.ip,
            proxy.port
        )))
    }
}
