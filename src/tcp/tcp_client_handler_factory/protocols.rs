use super::*;
use crate::config::H2MuxConfig;
use Protocol::*;

fn mux(handler: Handler, options: Option<H2MuxConfig>) -> Handler {
    if let Some(config) = options {
        Box::new(H2MuxClientHandler::new(
            Arc::from(handler),
            config.to_options(),
        ))
    } else {
        handler
    }
}

fn padding(padding_scheme: Option<Vec<String>>) -> io::Result<Arc<PaddingFactory>> {
    Ok(match padding_scheme {
        Some(lines) => {
            let scheme = lines.join("\n");
            Arc::new(PaddingFactory::new(scheme.as_bytes()).map_err(std::io::Error::other)?)
        }
        None => PaddingFactory::default_factory(),
    })
}

impl Hop<'_> {
    pub(super) fn protocols(self, protocol: Protocol) -> io::Result<Handler> {
        match protocol {
            Http {
                username,
                password,
                resolve_hostname,
                http_version,
            } => self.http(username, password, resolve_hostname, http_version),
            Socks {
                username,
                password,
                udp_mode,
            } => socks(username, password, udp_mode),
            protocol => self.password_protocol(protocol),
        }
    }
    fn http(
        self,
        username: Option<String>,
        password: Option<String>,
        resolve_hostname: bool,
        http_version: crate::config::HttpVersion,
    ) -> io::Result<Handler> {
        let credentials = create_auth_credentials(username, password);
        let resolver = resolve_hostname.then(|| self.resolver.clone());
        Ok(Box::new(
            HttpTcpClientHandler::new(credentials, resolver, http_version)
                .with_network(self.resolver),
        ))
    }
    fn password_protocol(self, protocol: Protocol) -> io::Result<Handler> {
        match protocol {
            Shadowsocks {
                config,
                udp_enabled,
            } => Ok(self.shadowsocks(config, udp_enabled)),
            Snell {
                config,
                udp_enabled,
            } => snell(config, udp_enabled),
            Naiveproxy {
                username,
                password,
                padding,
            } => Ok(Box::new(NaiveProxyTcpClientHandler::new(
                &username, &password, padding,
            ))),
            protocol => self.multiplexed(protocol),
        }
    }

    fn shadowsocks(self, config: ShadowsocksConfig, udp_enabled: bool) -> Handler {
        let clock = self.tls.clock();
        match config {
            ShadowsocksConfig::Legacy { cipher, password } => Box::new(
                ShadowsocksTcpHandler::new_client(cipher, &password, udp_enabled),
            ),
            ShadowsocksConfig::Aead2022 {
                cipher,
                key_bytes,
                identity_keys,
            } => Box::new(ShadowsocksTcpHandler::new_aead2022_client(
                cipher,
                &key_bytes,
                identity_keys,
                udp_enabled,
                clock.clone(),
            )),
        }
    }

    fn vmess(
        self,
        cipher: String,
        user_id: String,
        udp_enabled: bool,
        h2mux: Option<H2MuxConfig>,
    ) -> io::Result<Handler> {
        let clock = self.tls.clock().clone();
        let client = VmessTcpClientHandler::with_clock(&cipher, &user_id, udp_enabled, clock)?;
        Ok(mux(Box::new(client), h2mux))
    }
    fn multiplexed(self, protocol: Protocol) -> io::Result<Handler> {
        match protocol {
            Trojan {
                password,
                shadowsocks,
                h2mux,
            } => {
                let client = TrojanTcpHandler::new_client(&password, &shadowsocks);
                Ok(mux(Box::new(client), h2mux))
            }
            Vmess {
                cipher,
                user_id,
                udp_enabled,
                h2mux,
            } => self.vmess(cipher, user_id, udp_enabled, h2mux),
            protocol => other(protocol),
        }
    }
}
fn other(protocol: Protocol) -> io::Result<Handler> {
    match protocol {
        Vless { .. } => vless(protocol),
        Anytls { .. } => anytls(protocol),
        PortForward => Ok(Box::new(PortForwardClientHandler)),
        _ => Err(invalid("expected a TCP client protocol")),
    }
}

fn socks(
    username: Option<String>,
    password: Option<String>,
    udp_mode: crate::config::SocksUdpMode,
) -> io::Result<Handler> {
    let handler =
        SocksTcpClientHandler::from_credentials(username.as_deref(), password.as_deref())?;
    Ok(Box::new(handler.with_udp_mode(udp_mode)))
}
fn snell(config: ShadowsocksConfig, udp_enabled: bool) -> io::Result<Handler> {
    let ShadowsocksConfig::Legacy { cipher, password } = config else {
        return Err(invalid("Snell does not support shadowsocks 2022 ciphers"));
    };
    Ok(Box::new(SnellClientHandler::new(
        cipher,
        &password,
        udp_enabled,
    )))
}
fn vless(protocol: Protocol) -> io::Result<Handler> {
    let Vless {
        user_id,
        udp_enabled,
        h2mux,
        encryption,
        vision,
        ..
    } = protocol
    else {
        unreachable!()
    };
    if vision && h2mux.is_some() {
        return Err(invalid("Native VLESS Vision does not support H2MUX"));
    }
    let encryption = client_encryption(encryption)?;
    let client = VlessTcpClientHandler::new(&user_id, udp_enabled, encryption, vision)?;
    Ok(mux(Box::new(client), h2mux))
}

fn client_encryption(
    encryption: crate::config::vless::VlessEncryptionSetting,
) -> io::Result<Option<crate::vless::encryption::ClientEncryption>> {
    Ok(if encryption.is_disabled() {
        None
    } else {
        Some(crate::vless::encryption::ClientEncryption::new(
            encryption.as_str(),
        )?)
    })
}

fn anytls(protocol: Protocol) -> io::Result<Handler> {
    let options = pool_options(&protocol);
    let Anytls {
        password,
        udp_enabled,
        padding_scheme,
        ..
    } = protocol
    else {
        unreachable!()
    };

    let padding = padding(padding_scheme)?;
    Ok(Box::new(AnyTlsClientHandler::with_options(
        password,
        padding,
        udp_enabled,
        options,
    )))
}
fn pool_options(protocol: &Protocol) -> crate::anytls::PoolOptions {
    let Anytls {
        idle_session_check_interval_secs,
        idle_session_timeout_secs,
        min_idle_session,
        disable_reuse,
        ..
    } = protocol
    else {
        unreachable!()
    };
    crate::anytls::PoolOptions {
        idle_session_check_interval_secs: *idle_session_check_interval_secs,
        idle_session_timeout_secs: *idle_session_timeout_secs,
        min_idle_session: *min_idle_session,
        disable_reuse: *disable_reuse,
    }
}
