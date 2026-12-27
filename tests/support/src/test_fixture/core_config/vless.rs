use super::*;

impl Renderer<'_> {
    pub(super) fn vision_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreTlsVisionServer = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/tls_vision_server.json.in"),
            proxy.ip,
            proxy.port,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            TEST_UUID
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn vision_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreTlsVisionClient {
            upstream_ip,
            upstream_port,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/tls_vision_client.json.in"),
            upstream_ip, upstream_port, TEST_UUID, proxy.ip, proxy.port
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn vless(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::BlazeCoreVlessServer => Some(format!(
                include_str!("../templates/core/vless_server.json.in"),
                proxy.ip, proxy.port, TEST_UUID
            )),
            ProxyType::BlazeCoreVlessClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/core/vless_client.json.in"),
                upstream_ip, upstream_port, TEST_UUID, proxy.ip, proxy.port
            )),
            _ => None,
        })
    }

    pub(super) fn tls_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreVlessTlsServer = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/vless_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            TEST_UUID
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn tls_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        Ok(match &proxy.proxy_type {
            ProxyType::BlazeCoreVlessTlsClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/core/vless_tls_client.json.in"),
                upstream_ip, upstream_port, TEST_UUID, proxy.ip, proxy.port
            )),
            ProxyType::BlazeCoreH2muxVlessClient {
                upstream_ip,
                upstream_port,
            } => Some(format!(
                include_str!("../templates/core/h2mux_vless_client.json.in"),
                upstream_ip, upstream_port, TEST_UUID, proxy.ip, proxy.port
            )),
            _ => None,
        })
    }

    pub(super) fn vmess_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreVmessServer { cipher } = &proxy.proxy_type else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/vmess_server.json.in"),
            proxy.ip,
            proxy.port,
            TEST_UUID,
            cipher.as_str()
        )))
    }

    pub(super) fn vmess_tls_server(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreVmessTlsServer { cipher } = &proxy.proxy_type else {
            return Ok(None);
        };
        let (cert, key) = generate_test_cert()?;
        let cfg = format!(
            include_str!("../templates/core/vmess_tls_server.json.in"),
            proxy.ip,
            proxy.port,
            AsRef::<Path>::as_ref(&cert).to_str().unwrap(),
            AsRef::<Path>::as_ref(&key).to_str().unwrap(),
            TEST_UUID,
            cipher.as_str()
        );
        self.certs.push((cert, key));
        Ok(Some(cfg))
    }

    pub(super) fn vmess_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreVmessClient {
            upstream_ip,
            upstream_port,
            cipher,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/vmess_client.json.in"),
            upstream_ip,
            upstream_port,
            TEST_UUID,
            cipher.as_str(),
            proxy.ip,
            proxy.port
        )))
    }

    pub(super) fn vmess_tls_client(&mut self) -> Rendered {
        let proxy = self.proxy;
        let ProxyType::BlazeCoreVmessTlsClient {
            upstream_ip,
            upstream_port,
            cipher,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };
        Ok(Some(format!(
            include_str!("../templates/core/vmess_tls_client.json.in"),
            upstream_ip,
            upstream_port,
            TEST_UUID,
            cipher.as_str(),
            proxy.ip,
            proxy.port
        )))
    }
}
