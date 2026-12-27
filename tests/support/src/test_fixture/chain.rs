use super::*;

struct Upstream<'a> {
    ip: &'a mut String,
    port: &'a mut u16,
    reality: Option<&'a mut RealityConfig>,
}
impl<'a> Upstream<'a> {
    fn new(ip: &'a mut String, port: &'a mut u16, reality: Option<&'a mut RealityConfig>) -> Self {
        Self { ip, port, reality }
    }
    fn connect(self, next: &ProxyConfig) {
        if *self.port != 0 {
            return;
        }
        if let Some(config) = self.reality {
            let Some(server) = next.proxy_type.reality_server_config() else {
                return;
            };
            *config = server.clone();
        }
        self.ip.clone_from(&next.ip);
        *self.port = next.port;
    }
}
impl ProxyTestFixture {
    /// Wire up the proxy chain by setting upstream ports for client proxies.
    pub(super) fn wire_proxy_chain(&mut self) {
        for i in 1..self.proxies.len() {
            let (chain, next) = self.proxies.split_at_mut(i);
            if let Some(upstream) = chain[i - 1].proxy_type.upstream() {
                upstream.connect(&next[0]);
            }
        }
    }
}
impl ProxyType {
    fn reality_server_config(&self) -> Option<&RealityConfig> {
        match self {
            Self::BlazeCoreRealityServer { config }
            | Self::BlazeCoreRealityVisionServer { config }
            | Self::SingboxRealityVlessServer { config }
            | Self::SingboxRealityVisionServer { config }
            | Self::SingboxRealityTrojanServer { config } => Some(config),
            _ => None,
        }
    }
    fn upstream(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::SingboxH2muxVlessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::BlazeCoreH2muxVlessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.core_vless(),
        }
    }
    fn core_vless(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreTlsVisionClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::BlazeCoreVlessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::BlazeCoreVlessTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.singbox_vless(),
        }
    }
    fn singbox_vless(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::SingboxVisionClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxVlessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxVlessTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.vmess(),
        }
    }
    fn vmess(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreVmessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxVmessClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.vmess_tls(),
        }
    }
    fn vmess_tls(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreVmessTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxVmessTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.web(),
        }
    }
    fn web(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreSocksClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxSocksClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxHttpProxy {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.shadow_tls(),
        }
    }
    fn shadow_tls(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreShadowTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxShadowTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.shadowsocks(),
        }
    }
    fn shadowsocks(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreShadowsocksClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxShadowsocksClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxShadowsocksUotClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.any_tls(),
        }
    }
    fn any_tls(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::SingboxAnyTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::BlazeCoreAnyTlsClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::BlazeCoreSnellClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.naive(),
        }
    }
    fn naive(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreNaiveProxyClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxNaiveClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::NaiveProxyClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.quic(),
        }
    }
    fn quic(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::SingboxHysteria2Client {
                upstream_ip: ip,
                upstream_port: port,
                ..
            }
            | Self::SingboxTuicClient {
                upstream_ip: ip,
                upstream_port: port,
                ..
            } => Some(Upstream::new(ip, port, None)),
            _ => self.core_reality(),
        }
    }
    fn core_reality(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::BlazeCoreRealityClient {
                upstream_ip: ip,
                upstream_port: port,
                config,
            }
            | Self::BlazeCoreRealityVisionClient {
                upstream_ip: ip,
                upstream_port: port,
                config,
            } => Some(Upstream::new(ip, port, Some(config))),
            _ => self.singbox_reality(),
        }
    }
    fn singbox_reality(&mut self) -> Option<Upstream<'_>> {
        match self {
            Self::SingboxRealityVlessClient {
                upstream_ip: ip,
                upstream_port: port,
                config,
            }
            | Self::SingboxRealityVisionClient {
                upstream_ip: ip,
                upstream_port: port,
                config,
            }
            | Self::SingboxRealityTrojanClient {
                upstream_ip: ip,
                upstream_port: port,
                config,
            } => Some(Upstream::new(ip, port, Some(config))),
            _ => None,
        }
    }
}
