use super::*;

impl ProxyTestFixture {
    pub(super) fn uses_chromium_naive_client(&self) -> bool {
        self.proxies.iter().any(|proxy| {
            matches!(
                proxy.proxy_type,
                ProxyType::NaiveProxyClient { .. } | ProxyType::SingboxNaiveClient { .. }
            )
        })
    }

    pub(super) fn naive_server_certificate(
        &self,
        sni: &str,
    ) -> std::io::Result<(tempfile::TempPath, tempfile::TempPath)> {
        if self.uses_chromium_naive_client() {
            crate::certs::generate_ca_signed_cert_files(sni)
        } else {
            generate_test_cert()
        }
    }

    /// Generate config for native naive client/caddy server
    pub(super) fn generate_naive_config(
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
    const RENDERERS: [RenderStep<Self>; 2] = [Self::client, Self::caddy];
    fn render(&mut self) -> Rendered {
        for render in Self::RENDERERS {
            if let Some(value) = render(self)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }
    fn client(&mut self) -> Rendered {
        let proxy = self.proxy; // Native NaiveProxy client (naive binary)
        let ProxyType::NaiveProxyClient {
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
            include_str!("templates/naive/client.json.in"),
            proxy.ip, proxy.port, username, password, sni, upstream_port, sni, upstream_ip
        )))
    }
    fn caddy(&mut self) -> Rendered {
        let proxy = self.proxy; // Native NaiveProxy caddy server (forwardproxy)
        let ProxyType::NaiveProxyCaddyServer {
            username,
            password,
            sni,
        } = &proxy.proxy_type
        else {
            return Ok(None);
        };

        let (cert, key) = self.fixture.naive_server_certificate(sni)?;
        let encoded_creds = encode_credentials(username, password);
        let cfg = caddy_config(proxy, encoded_creds, &cert, &key);
        self.fixture.certs.push((cert, key));
        Ok(Some(cfg))
    }
}

fn encode_credentials(username: &str, password: &str) -> String {
    use base64::engine::{Engine as _, general_purpose::STANDARD as BASE64};
    // The decoded JSON bytes must retain the Base64 Authorization payload, so the
    // credentials use base64(base64("user:pass")).
    let credentials = format!("{}:{}", username, password);
    let first_encode = BASE64.encode(&credentials);
    BASE64.encode(&first_encode)
}

fn caddy_config(
    proxy: &ProxyConfig,
    encoded_creds: String,
    cert: &tempfile::TempPath,
    key: &tempfile::TempPath,
) -> String {
    // NOTE: forwardproxy by default blocks private IP ranges (10.0.0.0/8,
    // 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) as SSRF protection.
    // We need to add an explicit ACL rule to allow all addresses for testing.
    format!(
        include_str!("templates/naive/caddy_server.json.in"),
        proxy.ip,
        proxy.port,
        encoded_creds,
        AsRef::<Path>::as_ref(cert).to_str().unwrap(),
        AsRef::<Path>::as_ref(key).to_str().unwrap()
    )
}
