use super::*;
use crate::config::ResolvedTlsClientConfig;
use crate::reality::{RealityClientConfig, RealityInnerClientHandler};
use Protocol::*;

impl Hop<'_> {
    pub(super) fn layers(self, protocol: Protocol) -> io::Result<Handler> {
        match protocol {
            SudokuMask(config) => {
                let prepared = config.prepare()?;
                let inner = self.build(*config.protocol)?;
                Ok(Box::new(crate::sudoku_mask::handler::ClientHandler {
                    config: prepared,
                    inner,
                }))
            }
            Websocket(config) => self.websocket(config),
            Tls(config) => self.tls(config),
            Reality { .. } => self.reality(protocol),
            ShadowTls {
                password,
                sni_hostname,
                protocol,
            } => self.shadow(password, sni_hostname, *protocol),
            protocol => self.protocols(protocol),
        }
    }

    fn websocket(self, config: ResolvedWebsocketClientConfig) -> io::Result<Handler> {
        validate_websocket(&config)?;
        let authority = crate::http2::client::format_authority(self.location);
        let inner = self.inner(*config.protocol)?;
        let headers = config.matching_headers.map(|h| h.into_iter().collect());
        let ws = WebsocketTcpClientHandler::new(
            authority,
            config.matching_path,
            headers,
            config.ping_type,
            inner,
        );
        Ok(Box::new(ws.with_early_data(
            config.max_early_data,
            config.early_data_header_name.as_deref(),
        )))
    }

    fn prepare_tls(&mut self, tls: &mut ResolvedTlsClientConfig) -> io::Result<PreparedClientTls> {
        tls.key_exchange_groups.validate_vision(tls.vision)?;
        crate::config::validate_resolved_client_vision_protocol(tls.vision, &tls.protocol, "TLS")?;
        let configured = std::mem::take(&mut tls.sni_hostname);
        let sni = if configured.is_unspecified() {
            if let Some(hostname) = &self.default_sni {
                debug!("Using default sni hostname for TLS client connection: {hostname}");
            }
            self.default_sni.take()
        } else {
            configured.into_option()
        };
        let alpn = std::mem::take(&mut tls.alpn_protocols).into_vec();
        self.tls.prepare(tls, self.location, sni, alpn)
    }

    fn tls(mut self, mut tls: ResolvedTlsClientConfig) -> io::Result<Handler> {
        let prepared = self.prepare_tls(&mut tls)?;
        if tls.vision {
            let (uuid, udp) = vision_user(&tls.protocol)?;
            Ok(Box::new(TlsClientHandler::new_vision_vless(
                prepared.config,
                prepared.buffer_size,
                prepared.name,
                uuid,
                udp,
            )))
        } else {
            let handler = self.inner(*tls.protocol)?;
            Ok(Box::new(TlsClientHandler::new(
                prepared.config,
                prepared.buffer_size,
                prepared.name,
                handler,
            )))
        }
    }

    fn shadow(
        mut self,
        password: String,
        name: Option<String>,
        protocol: Protocol,
    ) -> io::Result<Handler> {
        let sni_hostname = name.or(self.default_sni.take());
        let enable_sni = sni_hostname.is_some();

        let server_name = match sni_hostname {
            Some(s) => rustls::pki_types::ServerName::try_from(s).map_err(std::io::Error::other)?,
            None => "example.com".try_into().unwrap(), // Fallback
        };
        let client_config = self.shadow_config(enable_sni)?;
        let handler = self.inner(protocol)?;
        Ok(Box::new(ShadowTlsClientHandler::new(
            password,
            client_config,
            server_name,
            handler,
        )))
    }
    fn shadow_config(&self, enable_sni: bool) -> io::Result<Arc<rustls::ClientConfig>> {
        // Create TLS config for ShadowTLS - must be TLS 1.3 only.
        // ShadowTLS v3 requires TLS 1.3: we modify the ClientHello session_id to embed
        // an HMAC tag, and rustls doesn't validate session_id echo for TLS 1.3 ServerHello.
        // TLS 1.2 would fail anyway (no supported_versions extension), but restricting
        // here provides defense in depth and fails fast at the TLS level.
        try_create_client_config_at(
            ClientTlsSettings {
                verify_webpki: false,
                server_fingerprints: Vec::new(),
                alpn_protocols: Vec::new(),
                enable_sni,
                client_key_and_cert: None,
                tls13_only: true,
                key_exchange_groups: &Default::default(),
            },
            self.tls.clock().time_provider(),
        )
        .map(Arc::new)
    }

    fn reality(mut self, mut config: Protocol) -> io::Result<Handler> {
        let settings = self.reality_settings(&mut config)?;
        let Reality {
            vision, protocol, ..
        } = config
        else {
            unreachable!()
        };
        let clock = self.tls.clock().clone();
        let inner = if vision {
            let (uuid, udp_enabled) = vision_user(&protocol)?;
            RealityInnerClientHandler::VisionVless { uuid, udp_enabled }
        } else {
            RealityInnerClientHandler::Default(self.inner(*protocol)?)
        };
        Ok(Box::new(RealityClientHandler::with_clock(
            settings, inner, clock,
        )))
    }

    fn reality_settings(&mut self, value: &mut Protocol) -> io::Result<RealityClientConfig> {
        validate_reality(value)?;
        let Reality {
            fingerprint,
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            ..
        } = value
        else {
            unreachable!()
        };
        let name = sni_hostname.take().or(self.default_sni.take());
        let mut settings = reality_peer(public_key, mldsa65_verify.as_deref(), short_id, name)?;
        settings.fingerprint = *fingerprint;
        settings.cipher_suites = std::mem::take(cipher_suites).into_vec();
        Ok(settings)
    }
}
fn reality_peer(
    public_key: &str,
    verify: Option<&str>,
    short_id: &str,
    sni: Option<String>,
) -> io::Result<RealityClientConfig> {
    let public_key = crate::reality::decode_public_key(public_key).map_err(io::Error::other)?;
    let mldsa65_verify = verify
        .map(crate::reality::decode_mldsa65_verify)
        .transpose()?;
    let short_id = crate::reality::decode_short_id(short_id).map_err(io::Error::other)?;
    let name = sni.ok_or_else(|| invalid("REALITY client requires sni_hostname"))?;
    let server_name = crate::reality::parse_server_name(&name)?;
    Ok(RealityClientConfig {
        public_key,
        short_id,
        mldsa65_verify,
        server_name,
        fingerprint: None,
        cipher_suites: Vec::new(),
    })
}
type VisionUser = (Box<[u8]>, bool);

fn vision_user(protocol: &Protocol) -> io::Result<VisionUser> {
    let Vless {
        user_id,
        udp_enabled,
        ..
    } = protocol
    else {
        return Err(invalid("Vision requires VLESS"));
    };
    Ok((parse_uuid(user_id)?.into_boxed_slice(), *udp_enabled))
}
fn validate_reality(value: &Protocol) -> io::Result<()> {
    let Reality {
        vision, protocol, ..
    } = value
    else {
        unreachable!()
    };
    crate::config::validate_resolved_client_vision_protocol(*vision, protocol, "REALITY")
}
fn validate_websocket(config: &ResolvedWebsocketClientConfig) -> io::Result<()> {
    crate::websocket::validate_early_data(
        config.matching_path.as_deref(),
        config.matching_headers.as_ref(),
        config.max_early_data,
        config.early_data_header_name.as_deref(),
        false,
    )
}
