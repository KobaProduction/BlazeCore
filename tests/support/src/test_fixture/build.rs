use super::*;

impl ProxyTestFixture {
    /// Build the fixture and start all servers
    pub async fn build(mut self) -> Result<BuiltFixture, Box<dyn std::error::Error>> {
        self.prepare()?;
        let mut state = Startup {
            local_servers: self.start_local_server().await?,
            ..Default::default()
        };
        self.setup_tun(&mut state).await?;
        self.start_core(&mut state).await?;
        self.start_peers(&mut state)?;

        // Wait for all listener ports to be ready
        self.ports.wait_for_all_ports().await?;
        self.finish(state)
    }

    pub(super) fn start_singbox_proxies(
        &mut self,
        proxies: &[ProxyConfig],
        guards: &mut Vec<ProcessGuard>,
        config_files: &mut Vec<tempfile::NamedTempFile>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for proxy in proxies {
            if let Some(config) = self.generate_singbox_config(proxy)? {
                let mut config: serde_json::Value = serde_json::from_str(&config)?;
                if config.get("dns").is_none()
                    && self
                        .local_server
                        .as_ref()
                        .is_some_and(|server| server.ip == "127.0.0.1")
                {
                    config["dns"] = serde_json::json!({"servers": [{
                        "type": "hosts", "predefined": {"localhost": ["127.0.0.1"]}
                    }]});
                }
                let config = serde_json::to_string(&config)?;
                let (guard, config_file) = start_singbox_server(&config)?;
                guards.push(guard);
                config_files.push(config_file);
            }
        }
        Ok(())
    }

    pub(super) async fn start_local_server(
        &mut self,
    ) -> Result<Vec<test_servers::TestServer>, Box<dyn std::error::Error>> {
        let Some(server) = &self.local_server else {
            return Ok(Vec::new());
        };
        let service = match server.protocol {
            LocalServerProtocol::Http => {
                test_servers::start_local_http_server(&server.ip, server.port).await?
            }
            LocalServerProtocol::HttpsTls12 => {
                start_https(server, TlsVersion::Tls12Only, &mut self.certs).await?
            }
            LocalServerProtocol::HttpsTls13 => {
                start_https(server, TlsVersion::Tls13Only, &mut self.certs).await?
            }
        };
        Ok(vec![service])
    }
}

type FixtureResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
#[derive(Default)]
struct Startup {
    tun_route: Option<RouteGuard>,
    guards: Vec<ProcessGuard>,
    local_servers: Vec<test_servers::TestServer>,
    config_files: Vec<tempfile::NamedTempFile>,
    tun_interface: Option<String>,
    tun_virtual_server_ip: Option<String>,
}
impl ProxyTestFixture {
    fn prepare(&mut self) -> FixtureResult {
        // Wire up proxy chain
        self.wire_proxy_chain();
        if self.uses_chromium_naive_client()
            && self.proxies.iter().any(|proxy| {
                matches!(
                    proxy.proxy_type,
                    ProxyType::NaiveProxyCaddyServer { .. } | ProxyType::SingboxNaiveServer { .. }
                )
            })
        {
            crate::certs::init_test_ca()?;
        }
        Ok(())
    }
    async fn setup_tun(&self, state: &mut Startup) -> FixtureResult {
        // Set up TUN entry if configured (must be done before starting proxies)
        // We start blazecore with a TUN server config that handles the TUN device
        if let Some(tun_proxy) = self.proxies.first()
            && let ProxyType::TunEntry {
                tun_name,
                tun_ip,
                virtual_server_ip: vip,
            } = &tun_proxy.proxy_type
        {
            self.start_tun(state, tun_name, tun_ip, vip).await?;
        }
        Ok(())
    }
    fn tun_config(&self, tun_name: &str, tun_ip: &str) -> String {
        // Get local server info for forwarding
        let local_server_ip = self
            .local_server
            .as_ref()
            .map(|s| s.ip.clone())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let local_server_port = self.local_server.as_ref().map(|s| s.port).unwrap_or(80);

        // Generate TUN server config for blazecore
        // The TUN server will forward all traffic to the local HTTP server
        format!(
            include_str!("templates/core/tun.json.in"),
            tun_name, tun_ip, local_server_ip, local_server_port,
        )
    }
    async fn start_tun(
        &self,
        state: &mut Startup,
        tun_name: &str,
        tun_ip: &str,
        vip: &str,
    ) -> FixtureResult {
        eprintln!(
            "[TUN] Setting up TUN via blazecore: device={} ip={} vip={}",
            tun_name, tun_ip, vip
        );
        let tun_config = self.tun_config(tun_name, tun_ip);

        eprintln!("[TUN] Starting blazecore with TUN config:\n{}", tun_config);

        // Start blazecore with sudo for TUN device creation
        let (tun_guard, tun_config_file) = start_blazecore_server_with_sudo(&tun_config)?;
        state.guards.push(tun_guard);
        state.config_files.push(tun_config_file);

        // Wait for TUN device to be created
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Self::install_route(state, tun_name, vip).await?;
        Ok(())
    }

    async fn install_route(state: &mut Startup, tun_name: &str, vip: &str) -> FixtureResult {
        // Add route for the virtual server IP through the TUN device
        let destination = format!("{vip}/32");
        state.tun_route = Some(add_route_via_device(&destination, tun_name)?);
        eprintln!("[TUN] Added route for {} via {}", vip, tun_name);

        state.tun_interface = Some(tun_name.to_owned());
        state.tun_virtual_server_ip = Some(vip.to_owned());

        // Give blazecore TUN server time to fully initialize
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        Ok(())
    }
    async fn start_core(&mut self, state: &mut Startup) -> FixtureResult {
        // Generate blazecore configs - each blazecore proxy gets its own process
        let blazecore_configs = self.generate_blazecore_configs()?;
        let has_quic_servers = self.proxies.iter().any(|p| {
            matches!(
                p.proxy_type,
                ProxyType::BlazeCoreHysteria2Server { .. } | ProxyType::BlazeCoreTuicServer { .. }
            )
        });
        for config in blazecore_configs {
            let (guard, config_file) = start_blazecore_server(&config)?;
            state.guards.push(guard);
            state.config_files.push(config_file);
        }

        // Wait for QUIC servers to start (no TCP readiness check for UDP)
        if has_quic_servers {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        Ok(())
    }
    fn start_peers(&mut self, state: &mut Startup) -> FixtureResult {
        // Generate and start sing-box configs (each needs separate process)
        let proxies_clone = self.proxies.clone();
        self.start_singbox_proxies(&proxies_clone, &mut state.guards, &mut state.config_files)?;
        for proxy in &proxies_clone {
            self.start_naive(proxy, state)?;
        }
        Ok(())
    }
    fn start_naive(&mut self, proxy: &ProxyConfig, state: &mut Startup) -> FixtureResult {
        if let Some(config) = self.generate_naive_config(proxy)? {
            match &proxy.proxy_type {
                ProxyType::NaiveProxyClient { .. } => {
                    let (guard, config_file) = start_naive_client(&config)?;
                    state.guards.push(guard);
                    state.config_files.push(config_file);
                }
                ProxyType::NaiveProxyCaddyServer { .. } => {
                    let (guard, config_file) = start_naive_caddy_server(&config)?;
                    state.guards.push(guard);
                    state.config_files.push(config_file);
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn finish(self, state: Startup) -> FixtureResult<BuiltFixture> {
        // Find entry IP and port (first proxy in chain)
        let first_proxy = self.proxies.first().ok_or("No proxies configured")?;

        Ok(BuiltFixture {
            _tun_route: state.tun_route,
            _guards: state.guards,
            _local_servers: state.local_servers,
            _config_files: state.config_files,
            _certs: self.certs,
            _tun_handles: Vec::new(),
            entry_ip: first_proxy.ip.clone(),
            entry_port: first_proxy.port,
            local_server_ip: self.local_server.as_ref().map(|s| s.ip.clone()),
            local_server_port: self.local_server.as_ref().map(|s| s.port),
            local_server_protocol: self.local_server.as_ref().map(|s| s.protocol),
            tun_interface: state.tun_interface,
            tun_virtual_server_ip: state.tun_virtual_server_ip,
        })
    }
}

async fn start_https(
    server: &LocalServerConfig,
    version: TlsVersion,
    certs: &mut Vec<(tempfile::TempPath, tempfile::TempPath)>,
) -> FixtureResult<test_servers::TestServer> {
    let (cert, key) = generate_test_cert()?;
    let service = test_servers::start_local_https_server(
        &server.ip,
        server.port,
        AsRef::<Path>::as_ref(&cert),
        AsRef::<Path>::as_ref(&key),
        version,
    )
    .await?;
    certs.push((cert, key));
    Ok(service)
}
