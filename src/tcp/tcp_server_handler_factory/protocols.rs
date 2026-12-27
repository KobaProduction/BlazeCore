use super::*;
use crate::config::vless::{VlessEncryptionLimits, VlessEncryptionSetting};
use crate::vless::encryption::ServerEncryption;
use crate::vless::vless_server_handler::{VlessSecurity, VlessUsers};
use Protocol::*;

impl Routing<'_> {
    pub(super) fn protocols(
        self,
        protocol: Protocol,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<Handler> {
        let services = &*scope.services;
        match protocol {
            Http { username, password } => Ok(Box::new(HttpTcpServerHandler::new(
                create_auth_credentials(username, password),
                self.selector.clone(),
                self.resolver.clone(),
                &services.resources,
            ))),
            Socks { .. } | Mixed { .. } => Ok(self.socks(protocol, services)),
            Shadowsocks {
                config,
                udp_enabled,
            } => Ok(self.shadowsocks(config, udp_enabled, services)),
            Snell { .. } => Ok(self.snell(protocol, services)),
            Vless { .. } => self.vless(protocol, scope),
            Vmess { .. } => self.vmess(protocol, services),
            Anytls { .. } => self.anytls(protocol, services),
            protocol => self.forward(protocol, services),
        }
    }

    fn socks(self, protocol: Protocol, services: &HandlerServices) -> Handler {
        let mixed = matches!(protocol, Mixed { .. });
        let (auth, udp) = socks_settings(protocol);
        let ip = self
            .bind_ip
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let routing = services.socks_routing(self.selector);
        let resolver = self.resolver.clone();
        if mixed {
            Box::new(MixedTcpServerHandler::for_runtime(
                auth, udp, ip, routing, resolver,
            ))
        } else {
            Box::new(SocksTcpServerHandler::for_runtime(
                auth, udp, ip, routing, resolver,
            ))
        }
    }
    fn udp_routes(
        self,
    ) -> (
        Arc<ClientProxySelector>,
        FixedUdpIngress,
        TargetedUdpIngress,
    ) {
        (
            self.selector.clone(),
            FixedUdpIngress::new(self.selector.clone()),
            TargetedUdpIngress::new(self.selector.clone()),
        )
    }
    fn shadowsocks(
        self,
        config: ShadowsocksConfig,
        udp_enabled: bool,
        services: &HandlerServices,
    ) -> Handler {
        let routes = self.udp_routes();
        let resolver = self.resolver.clone();
        let resources = &services.resources;
        match config {
            ShadowsocksConfig::Legacy { cipher, password } => {
                Box::new(ShadowsocksTcpHandler::new_server(
                    cipher,
                    &password,
                    udp_enabled,
                    routes,
                    resolver,
                    resources,
                ))
            }
            ShadowsocksConfig::Aead2022 {
                cipher, key_bytes, ..
            } => self.aead(cipher, &key_bytes, udp_enabled, services),
        }
    }
    fn aead(
        self,
        cipher: crate::shadowsocks::ShadowsocksCipher,
        key_bytes: &[u8],
        udp_enabled: bool,
        services: &HandlerServices,
    ) -> Handler {
        Box::new(ShadowsocksTcpHandler::new_aead2022_server(
            cipher,
            key_bytes,
            udp_enabled,
            self.udp_routes(),
            self.resolver.clone(),
            &services.transport(),
        ))
    }
    fn snell(self, protocol: Protocol, services: &HandlerServices) -> Handler {
        let Snell {
            cipher,
            password,
            udp_enabled,
        } = protocol
        else {
            unreachable!()
        };
        Box::new(SnellServerHandler::new(
            cipher.as_str().try_into().unwrap(),
            &password,
            udp_enabled,
            (
                self.selector.clone(),
                TargetedUdpIngress::new(self.selector.clone()),
            ),
            self.resolver.clone(),
            &services.resources,
        ))
    }
    fn vless(self, mut protocol: Protocol, scope: &mut ServiceScope<'_>) -> io::Result<Handler> {
        let security = scope.vless_security(&mut protocol)?;
        let services = &*scope.services;
        let (users, udp_enabled, fallback) = vless_settings(protocol, services)?;
        let routes = self.vless_routes();
        Ok(Box::new(VlessTcpServerHandler::for_runtime(
            users,
            udp_enabled,
            (routes, self.resolver.clone()),
            fallback,
            security,
            &services.transport(),
        )?))
    }
    fn vless_routes(self) -> VlessRoutes {
        VlessRoutes {
            selector: self.selector.clone(),
            fixed_udp: FixedUdpIngress::new(self.selector.clone()),
            session_udp: SessionUdpIngress::new(self.selector.clone()),
        }
    }
    fn vmess(self, protocol: Protocol, services: &HandlerServices) -> io::Result<Handler> {
        let (cipher, auth, udp_enabled) = vmess_settings(protocol, services)?;
        Ok(Box::new(VmessTcpServerHandler::for_runtime(
            &cipher,
            auth,
            udp_enabled,
            (self.vmess_routes(), self.resolver.clone()),
            &services.transport(),
            services.security.vmess.clone(),
        )?))
    }
    fn vmess_routes(self) -> VmessRoutes {
        VmessRoutes {
            selector: self.selector.clone(),
            fixed_udp: FixedUdpIngress::new(self.selector.clone()),
            session_udp: SessionUdpIngress::new(self.selector.clone()),
        }
    }
    fn anytls(self, protocol: Protocol, services: &HandlerServices) -> io::Result<Handler> {
        let (auth, padding, udp_enabled, fallback) = anytls_settings(protocol)?;
        // AnyTLS handles its logical streams internally, so it needs the proxy
        // provider directly (it won't inherit from outer handler through TcpForward)
        Ok(Box::new(AnyTlsServerHandler::for_runtime(
            auth,
            padding,
            crate::anytls::ServerRoutes::new(
                self.resolver.clone(),
                Arc::clone(self.selector),
                udp_enabled,
            ),
            fallback,
            &services.transport(),
        )))
    }
    fn forward(self, protocol: Protocol, services: &HandlerServices) -> io::Result<Handler> {
        match protocol {
            Trojan { .. } => self.trojan(protocol, services),
            PortForward { targets } => Ok(Box::new(PortForwardServerHandler::new(
                targets.into_vec(),
                self.selector.clone(),
            ))),
            Naiveproxy { .. } => Err(invalid(
                "NaiveProxy must be used inside a TLS or Reality protocol",
            )),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Unsupported TCP proxy protocol: {other}"),
            )),
        }
    }
    fn trojan(self, protocol: Protocol, services: &HandlerServices) -> io::Result<Handler> {
        let Trojan {
            password,
            managed_users,
            shadowsocks,
        } = protocol
        else {
            unreachable!()
        };
        Ok(Box::new(TrojanTcpHandler::for_runtime(
            password.as_deref(),
            managed_users,
            &shadowsocks,
            self.selector.clone(),
            self.resolver.clone(),
            &services.resources,
        )?))
    }
}

impl ServiceScope<'_> {
    fn vless_security(&mut self, protocol: &mut Protocol) -> io::Result<VlessSecurity> {
        let Vless {
            decryption,
            encryption_limits,
            vision,
            ..
        } = protocol
        else {
            unreachable!()
        };
        let encryption = self.encryption(decryption, encryption_limits.take())?;
        Ok(VlessSecurity {
            encryption,
            vision: *vision,
        })
    }
    fn encryption(
        &mut self,
        decryption: &VlessEncryptionSetting,
        limits: Option<VlessEncryptionLimits>,
    ) -> io::Result<Option<Arc<ServerEncryption>>> {
        if decryption.is_disabled() {
            if limits.is_some() {
                return Err(invalid(
                    "VLESS encryption_limits requires native decryption",
                ));
            }
            return Ok(None);
        }
        use std::collections::hash_map::Entry;
        let service = match self.services.vless.entry(self.path.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Arc::new(ServerEncryption::new(
                decryption.as_str(),
                limits.unwrap_or_default(),
            )?)),
        };
        Ok(Some(service.clone()))
    }
}
fn anytls_users(
    managed_users: bool,
    users: Option<OneOrSome<crate::config::server::AnyTlsUserConfig>>,
) -> crate::anytls::Authentication {
    if managed_users {
        crate::anytls::Authentication::Managed
    } else {
        crate::anytls::Authentication::from_passwords(users.into_iter().flat_map(|users| {
            users
                .into_vec()
                .into_iter()
                .map(|user| (user.name, user.password))
        }))
    }
}
fn padding(padding_scheme: Option<Vec<String>>) -> io::Result<Arc<PaddingFactory>> {
    let padding = if let Some(scheme_lines) = padding_scheme {
        let scheme_str = scheme_lines.join("\n");
        Arc::new(PaddingFactory::new(scheme_str.as_bytes()).map_err(std::io::Error::other)?)
    } else {
        PaddingFactory::default_factory()
    };
    Ok(padding)
}

type SocksCredentials = (String, String);

fn socks_settings(protocol: Protocol) -> (Option<SocksCredentials>, bool) {
    match protocol {
        Socks {
            username,
            password,
            udp_enabled,
        }
        | Mixed {
            username,
            password,
            udp_enabled,
        } => (create_auth_credentials(username, password), udp_enabled),
        _ => unreachable!(),
    }
}
type Fallback = Option<crate::address::NetLocation>;
fn vless_settings(
    protocol: Protocol,
    services: &HandlerServices,
) -> io::Result<(VlessUsers, bool, Fallback)> {
    let Vless {
        user_id,
        managed_users,
        udp_enabled,
        fallback,
        ..
    } = protocol
    else {
        unreachable!()
    };
    let users = VlessUsers::for_runtime(user_id.as_deref(), managed_users, || {
        services.managed_vless()
    })?;
    Ok((users, udp_enabled, fallback))
}
fn vmess_settings(
    protocol: Protocol,
    services: &HandlerServices,
) -> io::Result<(String, crate::vmess::VmessAuthentication, bool)> {
    let Vmess {
        cipher,
        user_id,
        managed_users,
        udp_enabled,
    } = protocol
    else {
        unreachable!()
    };
    let auth = crate::vmess::VmessAuthentication::for_runtime(
        user_id.as_deref(),
        managed_users,
        &services.resources,
    )?;
    Ok((cipher, auth, udp_enabled))
}
type AnyTlsSettings = (
    crate::anytls::Authentication,
    Arc<PaddingFactory>,
    bool,
    Fallback,
);

fn anytls_settings(protocol: Protocol) -> io::Result<AnyTlsSettings> {
    let Anytls {
        users,
        managed_users,
        padding_scheme,
        udp_enabled,
        fallback,
    } = protocol
    else {
        unreachable!()
    };
    let auth = anytls_users(managed_users, users);
    let padding = padding(padding_scheme)?;
    Ok((auth, padding, udp_enabled, fallback))
}
