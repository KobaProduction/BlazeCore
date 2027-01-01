use super::*;
use crate::config::server::ShadowTlsLocalHandshake;
use crate::rustls_config_util::{ServerTlsIdentity, try_create_server_config_at};

type Targets = FxHashMap<String, TlsServerTarget>;
impl Routing<'_> {
    pub(super) fn tls(
        self,
        protocol: Protocol,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<TlsServerHandler> {
        let Protocol::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            passthrough_targets,
            tls_buffer_size,
        } = protocol
        else {
            unreachable!()
        };
        let mut named = scope.targets("tls", tls_targets, |c, s| self.tls_target(c, s))?;
        let default = self.default_target(default_tls_target, scope)?;
        named.extend(scope.targets("shadowtls", shadowtls_targets, |c, s| self.shadow(c, s))?);
        named.extend(scope.targets("reality", reality_targets, |c, s| self.reality(c, s))?);
        for (name, target) in passthrough_targets {
            named.insert(name, scope.services.passthrough(target)?);
        }
        Ok(self.tls_handler(named, default, tls_buffer_size, scope.services))
    }
    fn default_target(
        self,
        config: Option<Box<ResolvedTlsServerConfig>>,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<Option<TlsServerTarget>> {
        config
            .map(|c| self.tls_target(*c, &mut scope.child("default".into())))
            .transpose()
    }

    fn tls_handler(
        self,
        named: Targets,
        default: Option<TlsServerTarget>,
        buffer_size: Option<usize>,
        services: &HandlerServices,
    ) -> TlsServerHandler {
        TlsServerHandler::with_clock(
            named,
            default,
            buffer_size,
            crate::tls_server_handler::TlsRuntime {
                resolver: self.resolver.clone(),
                clock: services.security.clock.clone(),
                egress: services.egress.clone(),
            },
        )
    }
    fn tls_target(
        self,
        mut c: ResolvedTlsServerConfig,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<TlsServerTarget> {
        c.key_exchange_groups.validate_vision(c.vision)?;
        check_vision(&c.protocol, c.vision)?;
        let server_config = server_tls(&mut c, &scope.services.security)?;
        let effective_selector = self.effective(c.override_rules, scope.services)?;
        let inner_protocol = self
            .nested(&effective_selector)
            .inner(c.protocol, c.vision, scope)?;
        Ok(TlsServerTarget::Tls {
            certificate_source: c.certificate_binding,
            server_config,
            effective_selector,
            inner_protocol,
        })
    }
    fn inner(
        self,
        protocol: Protocol,
        vision: bool,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<InnerProtocol> {
        if matches!(protocol, Protocol::Naiveproxy { .. }) {
            return Ok(naive(protocol, scope.services));
        }
        if vision {
            let config = create_vision_vless_config(&protocol, self.selector, scope.services)?;
            return Ok(InnerProtocol::VisionVless(config));
        }
        self.build(protocol, scope).map(InnerProtocol::Normal)
    }

    fn shadow(
        self,
        c: ResolvedShadowTlsServerConfig,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<TlsServerTarget> {
        let handshake = self.handshake(c.handshake, scope.services)?;
        let selector = self.effective(c.override_rules, scope.services)?;
        let handler = self.nested(&selector).build(c.protocol, scope)?;
        Ok(TlsServerTarget::ShadowTls(ShadowTlsServerTarget::new(
            c.password, handshake, handler,
        )))
    }
    fn handshake(
        self,
        config: ResolvedShadowTlsServerHandshakeConfig,
        services: &HandlerServices,
    ) -> io::Result<ShadowTlsServerTargetHandshake> {
        use ResolvedShadowTlsServerHandshakeConfig::*;
        match config {
            Local(handshake) => local_handshake(handshake, &services.security),
            Remote(handshake) => {
                let chain = services.transport().build_chain(
                    handshake.client_chain,
                    self.resolver.clone(),
                    services.resources.limits(),
                )?;
                Ok(ShadowTlsServerTargetHandshake::new_remote(
                    handshake.address,
                    chain,
                ))
            }
        }
    }
    fn reality(
        self,
        c: ResolvedRealityServerConfig,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<TlsServerTarget> {
        check_vision(&c.protocol, c.vision)?;
        let private_key = crate::reality::decode_private_key(&c.private_key)?;
        let short_ids = decode_ids(c.short_ids)?;
        let effective_selector = self.effective(c.override_rules, scope.services)?;
        let inner_protocol = self
            .nested(&effective_selector)
            .inner(c.protocol, c.vision, scope)?;
        let dest_client_chain = self.destination(c.dest_client_chain, scope.services)?;
        let peer = RealityPeer {
            private_key,
            short_ids,
            mldsa65_key: signing_key(c.mldsa65_seed.as_deref())?,
            dest: c.dest,
            max_time_diff: c.max_time_diff,
            min_client_version: c.min_client_version,
            max_client_version: c.max_client_version,
            cipher_suites: c.cipher_suites.into_vec(),
        };
        Ok(peer.target(effective_selector, inner_protocol, dest_client_chain))
    }
    fn destination(
        self,
        hops: NoneOrSome<ResolvedClientHop>,
        services: &HandlerServices,
    ) -> io::Result<crate::client_proxy_chain::ClientProxyChain> {
        services.transport().build_chain(
            dest_hops(hops),
            self.resolver.clone(),
            services.resources.limits(),
        )
    }
    pub(super) fn websocket(
        self,
        configs: OneOrSome<ResolvedWebsocketServerConfig>,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<Handler> {
        let targets = configs
            .into_vec()
            .into_iter()
            .enumerate()
            .map(|(index, c)| self.ws_target(c, &mut scope.child(format!("ws:{index}"))))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Box::new(WebsocketTcpServerHandler::new(targets)))
    }
    fn ws_target(
        self,
        c: ResolvedWebsocketServerConfig,
        scope: &mut ServiceScope<'_>,
    ) -> io::Result<WebsocketServerTarget> {
        validate_early_data(&c)?;
        let selector = self.effective(c.override_rules, scope.services)?;
        let handler = self.nested(&selector).build(c.protocol, scope)?;
        Ok(WebsocketServerTarget {
            matching_path: c.matching_path,
            matching_headers: c.matching_headers.map(|headers| {
                headers
                    .into_iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v))
                    .collect()
            }),
            early_data: crate::websocket::EarlyData::new(
                c.max_early_data,
                c.early_data_header_name.as_deref(),
            ),
            ping_type: c.ping_type,
            handler,
        })
    }
}

impl ServiceScope<'_> {
    fn targets<T>(
        &mut self,
        layer: &str,
        configs: impl IntoIterator<Item = (String, T)>,
        build: impl Fn(T, &mut ServiceScope<'_>) -> io::Result<TlsServerTarget>,
    ) -> io::Result<Targets> {
        configs
            .into_iter()
            .map(|(sni, c)| {
                let target = build(c, &mut self.child(format!("{layer}:{sni}")))?;
                Ok((sni, target))
            })
            .collect()
    }
}

fn check_vision(protocol: &Protocol, vision: bool) -> io::Result<()> {
    if vision && !matches!(protocol, Protocol::Vless { .. }) {
        return Err(invalid("Vision requires VLESS"));
    }
    Ok(())
}
fn validate_early_data(websocket_server_config: &ResolvedWebsocketServerConfig) -> io::Result<()> {
    crate::websocket::validate_early_data(
        websocket_server_config.matching_path.as_deref(),
        websocket_server_config.matching_headers.as_ref(),
        websocket_server_config.max_early_data,
        websocket_server_config.early_data_header_name.as_deref(),
        true,
    )
}
fn server_tls(
    c: &mut ResolvedTlsServerConfig,
    security: &ServerSecurity,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let identity = ServerTlsIdentity {
        cert_bytes: c.cert.as_bytes(),
        key_bytes: c.key.as_bytes(),
        source: c.certificate_binding.as_ref(),
    };
    let alpn = alpn(&c.protocol, std::mem::take(&mut c.alpn_protocols))?;
    let mut config = try_create_server_config_at(
        identity,
        crate::rustls_config_util::ServerTlsSettings {
            ca_cert_bytes: certs(std::mem::take(&mut c.client_ca_certs)),
            alpn_protocols: &alpn,
            client_fingerprints: &std::mem::take(&mut c.client_fingerprints).into_vec(),
            key_exchange_groups: &c.key_exchange_groups,
        },
        security.clock.time_provider(),
    )?;
    if c.allow_legacy_tls12_cbc {
        config.enable_legacy_tls12_cbc();
    }
    Ok(Arc::new(config))
}
fn certs(certs: NoneOrSome<String>) -> Vec<Vec<u8>> {
    certs
        .into_vec()
        .into_iter()
        .map(String::into_bytes)
        .collect()
}
fn alpn(protocol: &Protocol, alpn_protocols: NoneOrSome<String>) -> io::Result<Vec<String>> {
    let is_naive = matches!(protocol, ResolvedServerProxyConfig::Naiveproxy { .. });
    let effective_alpn: Vec<String> = if is_naive {
        let naive_alpn = vec!["h2".to_string(), "http/1.1".to_string()];
        let user_alpn = alpn_protocols.into_vec();
        if user_alpn != naive_alpn {
            log::warn!(
                "NaiveProxy requires ALPN [\"h2\", \"http/1.1\"], ignoring user-specified {:?}",
                user_alpn
            );
        }
        naive_alpn
    } else if matches!(protocol, Protocol::HttpRouter(_)) && alpn_protocols.is_unspecified() {
        vec!["h2".into(), "http/1.1".into()]
    } else if let ResolvedServerProxyConfig::Xhttp(config) = protocol {
        config.tls_alpn(&alpn_protocols)?
    } else {
        alpn_protocols.into_vec()
    };
    Ok(effective_alpn)
}
fn local_handshake(
    c: ShadowTlsLocalHandshake,
    security: &ServerSecurity,
) -> io::Result<ShadowTlsServerTargetHandshake> {
    let identity = ServerTlsIdentity {
        cert_bytes: c.cert.as_bytes(),
        key_bytes: c.key.as_bytes(),
        source: None,
    };
    let config = try_create_server_config_at(
        identity,
        crate::rustls_config_util::ServerTlsSettings {
            ca_cert_bytes: certs(c.client_ca_certs),
            alpn_protocols: &c.alpn_protocols.into_vec(),
            client_fingerprints: &c.client_fingerprints.into_vec(),
            key_exchange_groups: &Default::default(),
        },
        security.clock.time_provider(),
    )?;
    Ok(ShadowTlsServerTargetHandshake::new_local(Arc::new(config)))
}
fn decode_ids(ids: OneOrSome<String>) -> io::Result<Vec<[u8; 8]>> {
    ids.into_vec()
        .into_iter()
        .map(|id| crate::reality::decode_short_id(&id))
        .collect()
}
fn dest_hops(hops: NoneOrSome<ResolvedClientHop>) -> OneOrSome<ResolvedClientHop> {
    let hops = hops.into_vec();
    if hops.is_empty() {
        OneOrSome::One(ResolvedClientHop::Single(ResolvedClientConfig::default()))
    } else {
        OneOrSome::Some(hops)
    }
}
fn naive(protocol: Protocol, services: &HandlerServices) -> InnerProtocol {
    let Protocol::Naiveproxy {
        users,
        managed_users,
        padding,
        fallback,
        udp_enabled,
    } = protocol
    else {
        unreachable!()
    };
    InnerProtocol::Naive(NaiveConfig {
        resources: services.resources.clone(),
        users: naive_users(managed_users, users),
        fallback_path: fallback.map(|f| f.0),
        udp_enabled,
        padding_enabled: padding,
    })
}
fn naive_users(
    managed: bool,
    users: Option<OneOrSome<crate::config::server::NaiveUserConfig>>,
) -> NaiveUsers {
    let users = users
        .into_iter()
        .flat_map(OneOrSome::into_vec)
        .map(|user| (user.name, user.username, user.password));
    if managed {
        NaiveUsers::Managed
    } else {
        NaiveUsers::Static(Arc::new(UserLookup::new(users.collect())))
    }
}
fn create_vision_vless_config(
    protocol: &ResolvedServerProxyConfig,
    selector: &Arc<ClientProxySelector>,
    services: &HandlerServices,
) -> std::io::Result<VisionVlessConfig> {
    crate::config::validate_resolved_server_vision(true, protocol)?;
    let (users, udp_enabled, fallback) = vision_users(protocol, services)?;
    Ok(VisionVlessConfig {
        users,
        udp_enabled,
        fallback,
        fixed_udp: FixedUdpIngress::new(selector.clone()),
        session_udp: SessionUdpIngress::new(selector.clone()),
    })
}
type VisionUsers = (
    crate::vless::vless_server_handler::VlessUsers,
    bool,
    Option<crate::address::NetLocation>,
);

fn vision_users(protocol: &Protocol, services: &HandlerServices) -> io::Result<VisionUsers> {
    let Protocol::Vless {
        user_id,
        managed_users,
        udp_enabled,
        fallback,
        ..
    } = protocol
    else {
        return Err(invalid("Vision requires VLESS"));
    };
    let users = crate::vless::vless_server_handler::VlessUsers::for_runtime(
        user_id.as_deref(),
        *managed_users,
        || services.managed_access(),
    )?;
    Ok((users, *udp_enabled, fallback.clone()))
}
struct RealityPeer {
    private_key: [u8; 32],
    short_ids: Vec<[u8; 8]>,
    mldsa65_key: Option<Arc<aws_lc_rs::signature::PqdsaKeyPair>>,
    dest: crate::address::NetLocation,
    max_time_diff: Option<u64>,
    min_client_version: Option<[u8; 3]>,
    max_client_version: Option<[u8; 3]>,
    cipher_suites: Vec<crate::reality::CipherSuite>,
}
impl RealityPeer {
    fn target(
        self,
        effective_selector: Arc<ClientProxySelector>,
        inner_protocol: InnerProtocol,
        dest_client_chain: crate::client_proxy_chain::ClientProxyChain,
    ) -> TlsServerTarget {
        TlsServerTarget::Reality(RealityServerTarget {
            mldsa65_key: self.mldsa65_key,
            private_key: self.private_key,
            short_ids: self.short_ids,
            dest: self.dest,
            max_time_diff: self.max_time_diff,
            min_client_version: self.min_client_version,
            max_client_version: self.max_client_version,
            cipher_suites: self.cipher_suites,
            effective_selector,
            inner_protocol,
            dest_client_chain,
        })
    }
}
fn signing_key(seed: Option<&str>) -> io::Result<Option<Arc<aws_lc_rs::signature::PqdsaKeyPair>>> {
    seed.map(crate::reality::mldsa65_signing_key).transpose()
}
