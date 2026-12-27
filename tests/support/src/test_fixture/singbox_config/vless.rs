use super::*;

impl Renderer<'_> {
    pub(super) fn vision_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVisionServer = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/vision_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn http_vision(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::SingboxHttpProxy { .. } => Some(format!(
                include_str!("../templates/singbox/http_proxy.json.in"),
                proxy.ip, proxy.port
            )),
            ProxyType::SingboxVisionClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/singbox/vision_client.json.in"),
                proxy.ip, proxy.port, upstream_ip, upstream_port, TEST_UUID
            )),
            _ => None,
        })
    }

    pub(super) fn vless(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::SingboxVlessServer => Some(format!(
                include_str!("../templates/singbox/vless_server.json.in"),
                proxy.ip, proxy.port, TEST_UUID
            )),
            ProxyType::SingboxVlessClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/singbox/vless_client.json.in"),
                proxy.ip, proxy.port, upstream_ip, upstream_port, TEST_UUID
            )),
            _ => None,
        })
    }

    pub(super) fn tls_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVlessTlsServer = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/vless_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn tls_clients(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::SingboxVlessTlsClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/singbox/vless_tls_client.json.in"),
                proxy.ip, proxy.port, upstream_ip, upstream_port, TEST_UUID
            )),
            ProxyType::SingboxH2muxVlessClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/singbox/h2mux_vless_client.json.in"),
                proxy.ip, proxy.port, upstream_ip, upstream_port, TEST_UUID
            )),
            _ => None,
        })
    }

    pub(super) fn vmess_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVmessServer { .. } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/vmess_server.json.in"),
            proxy.ip, proxy.port, TEST_UUID
        )))
    }

    pub(super) fn vmess_tls_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVmessTlsServer { .. } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/singbox/vmess_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap()
        );
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn vmess_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVmessClient {
            upstream_ip,
            upstream_port,
            cipher,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/vmess_client.json.in"),
            proxy.ip,
            proxy.port,
            upstream_ip,
            upstream_port,
            TEST_UUID,
            cipher.as_str()
        )))
    }

    pub(super) fn vmess_tls_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::SingboxVmessTlsClient {
            upstream_ip,
            upstream_port,
            cipher,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/singbox/vmess_tls_client.json.in"),
            proxy.ip,
            proxy.port,
            upstream_ip,
            upstream_port,
            TEST_UUID,
            cipher.as_str()
        )))
    }
}
