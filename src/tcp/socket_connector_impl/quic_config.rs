use super::quic::SharedSockets;
use super::*;
use crate::config::quic_client::HoppingConfig;

struct Profile<'a> {
    protocol: &'a ResolvedClientProxyConfig,
    is_xhttp: bool,
    is_native: bool,
    chrome_initial: bool,
    obfs: Option<Obfuscation>,
    hopping: Option<HoppingConfig>,
    limits: GlobalLimits,
}
impl<'a> Profile<'a> {
    fn new(protocol: &'a ResolvedClientProxyConfig, limits: GlobalLimits) -> Self {
        let is_xhttp = xhttp_connector::contains(protocol);
        let is_native = protocol.is_native_quic();
        let chrome_initial = is_xhttp
            && xhttp_connector::quic_params(protocol)
                .is_none_or(|params| params.chrome_initial_profile());
        let (obfs, hopping) = match protocol {
            crate::config::ResolvedClientProxyConfig::Hysteria2(settings) => {
                (settings.obfs.clone(), settings.hopping.clone())
            }
            _ => (None, None),
        };
        Self {
            protocol,
            is_xhttp,
            is_native,
            chrome_initial,
            obfs,
            hopping,
            limits,
        }
    }
    fn uni_streams(&self) -> u32 {
        if matches!(self.protocol, ResolvedClientProxyConfig::Tuic(_)) {
            self.limits
                .max_streams_per_connection
                .unwrap_or(1024)
                .min(1024) as u32
        } else if self.is_xhttp || self.is_native {
            16
        } else {
            0
        }
    }
    fn transport(&self) -> (quinn::TransportConfig, usize) {
        let limits = self.limits;
        let mut transport = quinn::TransportConfig::default();
        let memory_bytes =
            crate::resources::configure_quic_transport_with_limits(&mut transport, limits);
        transport
            .max_concurrent_bidi_streams(0_u32.into())
            .max_concurrent_uni_streams(self.uni_streams().into())
            .keep_alive_interval(
                xhttp_connector::keep_alive(self.protocol)
                    .unwrap_or(Some(std::time::Duration::from_secs(15))),
            )
            .max_idle_timeout(Some(
                std::time::Duration::from_secs(if self.is_xhttp { 300 } else { 30 })
                    .try_into()
                    .unwrap(),
            ));
        self.apply_profile(&mut transport);
        (transport, memory_bytes)
    }
    fn apply_profile(&self, transport: &mut quinn::TransportConfig) {
        if self.is_xhttp {
            transport
                .datagram_receive_buffer_size(None)
                .datagram_send_buffer_size(0);
        }
        if self.obfs.is_some() {
            let mut mtu = quinn::MtuDiscoveryConfig::default();
            mtu.upper_bound(1452 - crate::quic_client::salamander::OVERHEAD);
            transport.mtu_discovery_config(Some(mtu));
        }
        self.apply_params(transport);
    }
    fn apply_params(&self, transport: &mut quinn::TransportConfig) {
        let limits = self.limits;
        if let Some(params) = xhttp_connector::quic_params(self.protocol) {
            params.apply(transport, limits);
            let limit = limits.max_streams_per_connection.unwrap_or(1024).min(1024) as u32;
            transport.max_concurrent_bidi_streams(params.stream_limit(0, limit).into());
        } else if self.is_xhttp {
            crate::config::xhttp::XhttpQuicParams::default().configure_congestion(transport);
        }
        if self.chrome_initial {
            quic_profile::configure_transport(transport, limits);
        }
    }

    fn alpn(&self, protocols: crate::option_util::NoneOrSome<String>) -> Vec<String> {
        if (self.is_xhttp || self.is_native) && protocols.is_unspecified() {
            vec!["h3".to_owned()]
        } else {
            protocols.into_vec()
        }
    }
    fn tls(
        &self,
        settings: ClientQuicConfig,
        enable_sni: bool,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<rustls::ClientConfig> {
        let default_groups = settings.key_exchange_groups.is_default();
        let client_key_and_cert = settings
            .key
            .zip(settings.cert)
            .map(|(key, cert)| (key.into_bytes(), cert.into_bytes()));
        let tls = ClientTlsSettings {
            verify_webpki: settings.verify,
            server_fingerprints: settings.server_fingerprints.into_vec(),
            alpn_protocols: self.alpn(settings.alpn_protocols),
            enable_sni,
            client_key_and_cert,
            tls13_only: false,
            key_exchange_groups: &settings.key_exchange_groups,
        };
        let mut config = try_create_client_config_at(tls, factory.clock().time_provider())?;
        if self.chrome_initial && default_groups {
            quic_profile::configure_tls(&mut config);
        }
        Ok(config)
    }
    fn client(&self, tls: rustls::ClientConfig) -> io::Result<(quinn::ClientConfig, QuicBuffers)> {
        let mut config = client_config(tls)?;
        let (transport, memory_bytes) = self.transport();
        config.transport_config(Arc::new(transport));
        let socket_buffer = self.limits.quic_socket_buffer;
        Ok((
            config,
            QuicBuffers {
                memory_bytes,
                socket_buffer,
            },
        ))
    }
    fn endpoints(
        self,
        target_address: &NetLocation,
        bind_interface: Option<&str>,
        tls: rustls::ClientConfig,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<QuicEndpoints> {
        let (mut config, buffers) = self.client(tls)?;
        if self.chrome_initial {
            quic_profile::configure_client(&mut config);
            return Ok(chrome(config, buffers, factory));
        }
        if let Some(settings) = self.hopping {
            return Ok(hopping(settings, self.obfs, config, buffers, factory));
        }
        let count = shared_quic_endpoint_count(factory.workers(), self.is_native);
        let sockets = SharedSockets {
            target: target_address.clone(),
            bind_interface: bind_interface.map(str::to_owned),
            obfs: self.obfs,
            buffers,
            config,
            resources: factory.resources().clone(),
        };
        QuicEndpoints::shared(sockets, count, factory.egress().clone())
    }
}

fn chrome(
    config: quinn::ClientConfig,
    buffers: QuicBuffers,
    factory: &ClientTransportFactory<'_>,
) -> QuicEndpoints {
    QuicEndpoints::ChromeInitial(Box::new(ChromeInitialEndpoint {
        config,
        memory_bytes: buffers.memory_bytes,
        socket_buffer: buffers.socket_buffer,
        resources: factory.resources().clone(),
        egress: factory.egress().clone(),
    }))
}
fn hopping(
    settings: HoppingConfig,
    obfs: Option<Obfuscation>,
    config: quinn::ClientConfig,
    buffers: QuicBuffers,
    factory: &ClientTransportFactory<'_>,
) -> QuicEndpoints {
    let QuicBuffers {
        memory_bytes,
        socket_buffer,
    } = buffers;
    QuicEndpoints::Hopping(Box::new(HoppingEndpoint {
        settings,
        obfs,
        config,
        memory_bytes,
        socket_buffer,
        resources: factory.resources().clone(),
        egress: factory.egress().clone(),
    }))
}
fn client_config(rustls_client_config: rustls::ClientConfig) -> io::Result<quinn::ClientConfig> {
    let tls13_suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(t) => t,
        _ => {
            panic!("Could not retrieve Tls13CipherSuite");
        }
    };
    let quic_client_config = quinn::crypto::rustls::QuicClientConfig::with_initial(
        Arc::new(rustls_client_config),
        tls13_suite.quic_suite().unwrap(),
    )
    .map_err(std::io::Error::other)?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_client_config)))
}
fn sni(settings: &ClientQuicConfig, target: &NetLocation) -> Option<String> {
    if !settings.sni_hostname.is_unspecified() {
        return settings.sni_hostname.clone().into_option();
    }
    let hostname = target.address().hostname()?;
    debug!("Using default sni hostname for QUIC client connection: {hostname}");
    Some(hostname.to_string())
}
pub(super) fn configure(
    config: &ResolvedClientConfig,
    target_address: Option<&NetLocation>,
    limits: GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<TransportConfig> {
    // QUIC requires a target address for endpoint creation
    let target_address = target_address.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "QUIC transport requires a target address",
        )
    })?;
    let settings = config.quic_settings.clone().unwrap_or_default();
    let sni_hostname = sni(&settings, target_address);
    let profile = Profile::new(&config.protocol, limits);
    let native = profile.is_native;
    let tls = profile.tls(settings, sni_hostname.is_some(), factory)?;
    let bind = config.bind_interface.clone().into_option();
    let endpoints = profile.endpoints(target_address, bind.as_deref(), tls, factory)?;
    Ok(TransportConfig::Quic {
        sni_hostname,
        endpoints,
        native,
    })
}
