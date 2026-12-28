use super::*;
use crate::config::types::{
    rules::ClientChainHop,
    server::{
        RealityServerConfig, ShadowTlsLocalHandshake, ShadowTlsServerConfig, WebsocketServerConfig,
    },
    xhttp::XhttpServerConfig,
};
use crate::sudoku_mask::SudokuMaskConfig;
use ResolvedServerProxyConfig as Proxy;
use ServerProtocolContext::{Stream, Tls};
use ServerProxyConfig as Source;
use std::io::{self, Error, ErrorKind};

pub(super) fn resolve_server_proxy_config(
    mut source: Source,
    bindings: &Bindings<'_>,
    context: ServerProtocolContext,
) -> io::Result<Proxy> {
    validate_server_proxy_scalars(&mut source, context)?;
    match source {
        Source::Wireguard(_) => unreachable!("nested WireGuard rejected by structure validation"),
        Source::SudokuMask(config) => sudoku(config, bindings),
        Source::Xhttp(config) => xhttp(*config, bindings),
        Source::HttpRouter(config) => Ok(Proxy::HttpRouter(config)),
        Source::Websocket { targets } => websocket(*targets, bindings),
        Source::Tls { .. } => resolve_tls(source, bindings, context),
        leaf => Ok(crate::config::lower::server_leaf(leaf)),
    }
}

fn sudoku(config: SudokuMaskConfig<Source>, bindings: &Bindings<'_>) -> io::Result<Proxy> {
    let protocol = Box::new(resolve_server_proxy_config(
        *config.protocol,
        bindings,
        Stream,
    )?);
    Ok(Proxy::SudokuMask(rebind_record!(
        SudokuMaskConfig,
        config,
        { protocol },
        password,
        ascii,
        custom_table,
        custom_tables,
        padding_min,
        padding_max,
    )))
}

fn xhttp(config: XhttpServerConfig, bindings: &Bindings<'_>) -> io::Result<Proxy> {
    let protocol = Box::new(resolve_server_proxy_config(
        *config.protocol,
        bindings,
        Stream,
    )?);
    let server = rebind_record! {
        ResolvedXhttpServerConfig, config, {protocol},
        path, host, matching_headers, mode, http_version, session_id_placement, session_id_key,
        seq_placement, seq_key, uplink, padding, session_ids, x_padding_bytes, sc_max_each_post_bytes,
        sc_max_buffered_posts, sc_stream_up_server_secs, server_max_header_bytes, no_sse_header,
        h2_params, xmux, quic_params, limits,
    };
    Ok(Proxy::Xhttp(Box::new(server)))
}
fn websocket(
    targets: OneOrSome<WebsocketServerConfig>,
    bindings: &Bindings<'_>,
) -> io::Result<Proxy> {
    let targets = plan_ops::map_one(targets, &mut |config| websocket_target(config, bindings))?;
    Ok(Proxy::Websocket {
        targets: Box::new(targets),
    })
}
fn websocket_target(
    config: WebsocketServerConfig,
    bindings: &Bindings<'_>,
) -> io::Result<ResolvedWebsocketServerConfig> {
    crate::websocket::validate_early_data(
        config.matching_path.as_deref(),
        config.matching_headers.as_ref(),
        config.max_early_data,
        config.early_data_header_name.as_deref(),
        true,
    )?;
    let protocol = resolve_server_proxy_config(config.protocol, bindings, Stream)?;
    let override_rules = bindings.resolve(config.override_rules)?;
    Ok(
        rebind_record!(ResolvedWebsocketServerConfig,config,{protocol,override_rules},
            matching_path,matching_headers,max_early_data,early_data_header_name,ping_type,
        ),
    )
}

type Targets<T> = HashMap<String, T>;
#[derive(Default)]
struct TlsTargets {
    tls: Targets<ResolvedTlsServerConfig>,
    default: Option<Box<ResolvedTlsServerConfig>>,
    shadow: Targets<ResolvedShadowTlsServerConfig>,
    reality: Targets<ResolvedRealityServerConfig>,
    passthrough: Targets<crate::http_router::Target>,
    names: HashMap<String, &'static str>,
}

fn resolve_tls(
    source: Source,
    bindings: &Bindings<'_>,
    context: ServerProtocolContext,
) -> io::Result<Proxy> {
    let Source::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        passthrough_targets,
        tls_buffer_size,
    } = source
    else {
        unreachable!("expected TLS listener")
    };
    let mut targets = TlsTargets::default();
    targets.passthrough(passthrough_targets)?;
    targets.standard(tls_targets, default_tls_target, bindings, context)?;
    targets.shadows(shadowtls_targets, bindings)?;
    targets.realities(reality_targets, bindings)?;
    targets.finish(tls_buffer_size)
}

impl TlsTargets {
    fn standard(
        &mut self,
        targets: Targets<TlsServerConfig>,
        default: Option<Box<TlsServerConfig>>,
        bindings: &Bindings<'_>,
        context: ServerProtocolContext,
    ) -> io::Result<()> {
        for (name, config) in targets {
            self.register(&name, "TLS")?;
            self.tls
                .insert(name, resolve_tls_server(config, bindings, context)?);
        }
        self.default = default
            .map(|config| resolve_tls_server(*config, bindings, context).map(Box::new))
            .transpose()?;
        Ok(())
    }
    fn shadows(
        &mut self,
        targets: Targets<ShadowTlsServerConfig>,
        bindings: &Bindings<'_>,
    ) -> io::Result<()> {
        for (name, config) in targets {
            validate_nonempty_secret(&config.password, "ShadowTLS")?;
            self.register(&name, "ShadowTLS")?;
            self.shadow.insert(name, shadow(config, bindings)?);
        }
        Ok(())
    }
    fn realities(
        &mut self,
        targets: Targets<RealityServerConfig>,
        bindings: &Bindings<'_>,
    ) -> io::Result<()> {
        for (name, config) in targets {
            validate_server_vision(config.vision, &config.protocol)?;
            self.register(&name, "REALITY")?;
            let server = reality(&name, config, bindings)?;
            self.reality.insert(name, server);
        }
        Ok(())
    }
    fn register(&mut self, name: &str, kind: &'static str) -> io::Result<()> {
        if let Some(first) = self.names.insert(name.to_ascii_lowercase(), kind) {
            return Err(duplicate(name, first, kind));
        }
        Ok(())
    }

    fn passthrough(&mut self, targets: Targets<crate::http_router::Target>) -> io::Result<()> {
        for (name, target) in targets {
            if name.ends_with('.') || rustls::pki_types::DnsName::try_from(name.as_str()).is_err() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "expected a DNS name in passthrough_targets",
                ));
            }
            self.register(&name, "passthrough")?;
            target.validate()?;
            self.passthrough.insert(name.to_ascii_lowercase(), target);
        }
        Ok(())
    }

    fn empty(&self) -> bool {
        self.tls.is_empty()
            && self.default.is_none()
            && self.shadow.is_empty()
            && self.reality.is_empty()
            && self.passthrough.is_empty()
    }
    fn finish(self, tls_buffer_size: Option<usize>) -> io::Result<Proxy> {
        if self.empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "TLS server has no entries",
            ));
        }
        check_buffer(tls_buffer_size)?;
        Ok(Proxy::Tls {
            tls_targets: self.tls,
            default_tls_target: self.default,
            shadowtls_targets: self.shadow,
            reality_targets: self.reality,
            passthrough_targets: self.passthrough,
            tls_buffer_size,
        })
    }
}
fn check_buffer(size: Option<usize>) -> io::Result<()> {
    if size.is_some_and(|s| s < MIN_TLS_BUFFER_SIZE) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("TLS buffer size must be at least {MIN_TLS_BUFFER_SIZE}"),
        ));
    }
    Ok(())
}
fn duplicate(name: &str, first: &str, second: &str) -> Error {
    Error::new(
        ErrorKind::InvalidInput,
        format!("duplicated SNI hostname between {first} and {second} targets: {name}"),
    )
}

fn shadow(
    config: ShadowTlsServerConfig,
    bindings: &Bindings<'_>,
) -> io::Result<ResolvedShadowTlsServerConfig> {
    let handshake = handshake(config.handshake, bindings)?;
    let protocol = resolve_server_proxy_config(config.protocol, bindings, Stream)?;
    let override_rules = bindings.resolve(config.override_rules)?;
    Ok(ResolvedShadowTlsServerConfig {
        password: config.password,
        handshake,
        protocol,
        override_rules,
    })
}
fn handshake(
    config: ShadowTlsServerHandshakeConfig,
    bindings: &Bindings<'_>,
) -> io::Result<ResolvedShadowTlsServerHandshakeConfig> {
    use ResolvedShadowTlsServerHandshakeConfig as Handshake;
    match config {
        ShadowTlsServerHandshakeConfig::Local(mut local) => {
            prepare_local(&mut local, bindings.pems)?;
            Ok(Handshake::Local(local))
        }
        ShadowTlsServerHandshakeConfig::Remote(remote) => {
            let chain = bindings.compile_hops(remote.client_chain)?;
            let target = ResolvedShadowTlsRemoteHandshake {
                address: remote.address,
                client_chain: chain.hops,
            };
            Ok(Handshake::Remote(target))
        }
    }
}

fn prepare_local(local: &mut ShadowTlsLocalHandshake, pems: &NamedPems) -> io::Result<()> {
    embed_pem_from_map(&mut local.cert, pems)?;
    embed_pem_from_map(&mut local.key, pems)?;
    for cert in local.client_ca_certs.iter_mut() {
        embed_pem_from_map(cert, pems)?;
    }
    validate_server_certificates(&local.cert, &local.key, &local.client_ca_certs, None)?;
    normalize_fingerprints(&mut local.client_fingerprints, "Client")?;
    Ok(())
}

fn reality(
    name: &str,
    config: RealityServerConfig,
    bindings: &Bindings<'_>,
) -> io::Result<ResolvedRealityServerConfig> {
    validate_reality_private_key(&config.private_key, name)?;
    if let Some(seed) = &config.mldsa65_seed {
        crate::reality::decode_mldsa65_seed(seed)?;
    }
    validate_reality_server_short_ids(&config.short_ids, name)?;
    let dest_client_chain = destination(config.dest_client_chain, bindings)?;
    let protocol = resolve_server_proxy_config(config.protocol, bindings, Tls)?;
    let override_rules = bindings.resolve(config.override_rules)?;
    Ok(
        rebind_record!(ResolvedRealityServerConfig,config,{protocol,dest_client_chain,override_rules},
            mldsa65_seed,private_key,short_ids,dest,max_time_diff,min_client_version,max_client_version,cipher_suites,vision,
        ),
    )
}
fn destination(
    hops: NoneOrSome<ClientChainHop>,
    bindings: &Bindings<'_>,
) -> io::Result<NoneOrSome<ResolvedClientHop>> {
    if hops.is_empty() {
        return Ok(match hops {
            NoneOrSome::Unspecified => NoneOrSome::Unspecified,
            _ => NoneOrSome::None,
        });
    }
    let chain = bindings.compile_hops(OneOrSome::Some(hops.into_vec()))?;
    Ok(NoneOrSome::Some(chain.hops.into_vec()))
}

fn check_tls(config: &TlsServerConfig) -> io::Result<()> {
    config.key_exchange_groups.validate_vision(config.vision)?;
    check_router_alpn(config)?;
    if config.allow_legacy_tls12_cbc
        && (config.vision || config.key_exchange_groups.requires_hybrid())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "allow_legacy_tls12_cbc requires a TLS 1.2 TCP listener without Vision",
        ));
    }
    validate_server_vision(config.vision, &config.protocol)
}

fn check_router_alpn(config: &TlsServerConfig) -> io::Result<()> {
    if matches!(config.protocol, Source::HttpRouter(_))
        && config
            .alpn_protocols
            .iter()
            .any(|p| !matches!(p.as_str(), "h2" | "http/1.1"))
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "http_router requires HTTP/2 or HTTP/1.1 ALPN",
        ));
    }
    Ok(())
}

fn prepare_tls(config: &mut TlsServerConfig, pems: &NamedPems) -> io::Result<()> {
    embed_pem_from_map(&mut config.cert, pems)?;
    embed_pem_from_map(&mut config.key, pems)?;
    for cert in config.client_ca_certs.iter_mut() {
        embed_pem_from_map(cert, pems)?;
    }
    validate_server_certificates(
        &config.cert,
        &config.key,
        &config.client_ca_certs,
        config.certificate_binding.as_ref(),
    )?;
    normalize_fingerprints(&mut config.client_fingerprints, "Client")
}

fn resolve_tls_server(
    mut config: TlsServerConfig,
    bindings: &Bindings<'_>,
    context: ServerProtocolContext,
) -> io::Result<ResolvedTlsServerConfig> {
    check_tls(&config)?;
    prepare_tls(&mut config, bindings.pems)?;
    let inner = match context {
        ServerProtocolContext::NetworkTcp => ServerProtocolContext::NetworkTls,
        _ => Tls,
    };
    let protocol = resolve_server_proxy_config(config.protocol, bindings, inner)?;
    let override_rules = bindings.resolve(config.override_rules)?;
    Ok(
        rebind_record!(ResolvedTlsServerConfig,config,{protocol,override_rules},
            certificate_source,certificate_binding,key_exchange_groups,allow_legacy_tls12_cbc,
            cert,key,alpn_protocols,client_ca_certs,client_fingerprints,vision,
        ),
    )
}
