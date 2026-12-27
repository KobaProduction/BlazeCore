use super::*;
struct Outer {
    xhttp: Box<ResolvedXhttpClientConfig>,
    sni: Option<String>,
    security: Security,
    tls_alpn: Option<XhttpVersion>,
    suppresses_h2_alpn: bool,
}
impl Outer {
    fn plain(
        config: &ResolvedClientConfig,
        xhttp: Box<ResolvedXhttpClientConfig>,
        default_sni: Option<String>,
    ) -> Self {
        let sni = match config.quic_settings.as_ref() {
            Some(q) if !q.sni_hostname.is_unspecified() => q.sni_hostname.clone().into_option(),
            _ => default_sni,
        };
        Self {
            xhttp,
            sni,
            security: Security::Plain,
            tls_alpn: None,
            suppresses_h2_alpn: false,
        }
    }
    fn tls(
        config: &ResolvedClientConfig,
        tls: &ResolvedTlsClientConfig,
        default_sni: Option<String>,
        client_tls: ClientTls<'_>,
    ) -> io::Result<Self> {
        let ResolvedClientProxyConfig::Xhttp(xhttp) = tls.protocol.as_ref() else {
            return Err(invalid("XHTTP must be directly inside TLS"));
        };
        if tls.vision {
            return Err(invalid("Vision cannot wrap XHTTP"));
        }
        let xhttp = xhttp.clone();
        let sni = if tls.sni_hostname.is_unspecified() {
            default_sni
        } else {
            tls.sni_hostname.clone().into_option()
        };
        let (version, alpn) = tls_http_version(xhttp.http_version, tls)?;
        let prepared = client_tls.prepare(tls, &config.address, sni.clone(), vec![alpn.into()])?;
        Self::secured(xhttp, sni, tls, version, prepared)
    }
    fn secured(
        xhttp: Box<ResolvedXhttpClientConfig>,
        sni: Option<String>,
        tls: &ResolvedTlsClientConfig,
        version: XhttpVersion,
        prepared: PreparedClientTls,
    ) -> io::Result<Self> {
        let PreparedClientTls {
            config,
            name,
            buffer_size,
        } = prepared;
        Ok(Self {
            xhttp,
            sni,
            security: Security::Tls {
                config,
                name,
                buffer_size,
            },
            tls_alpn: Some(version),
            suppresses_h2_alpn: version == XhttpVersion::H2
                && tls.fingerprint.is_some_and(TlsFingerprint::suppresses_alpn),
        })
    }
    fn reality(
        config: &ResolvedClientConfig,
        mut outer: ResolvedClientProxyConfig,
        resolver: Arc<dyn Resolver>,
        client_tls: ClientTls<'_>,
    ) -> io::Result<Self> {
        let (xhttp, sni) = reality_profile(config, &mut outer)?;
        let handler = crate::tcp::tcp_client_handler_factory::create_tcp_client_handler_at(
            outer,
            &config.address,
            resolver,
            client_tls,
        )?;
        if !matches!(xhttp.http_version, XhttpVersion::Auto | XhttpVersion::H2) {
            return Err(invalid("REALITY XHTTP requires H2"));
        }
        Ok(Self {
            xhttp,
            sni,
            security: Security::Reality(handler),
            tls_alpn: Some(XhttpVersion::H2),
            suppresses_h2_alpn: false,
        })
    }
}
type RealityProfile = (Box<ResolvedXhttpClientConfig>, Option<String>);

fn reality_profile(
    config: &ResolvedClientConfig,
    outer: &mut ResolvedClientProxyConfig,
) -> io::Result<RealityProfile> {
    let ResolvedClientProxyConfig::Reality {
        protocol,
        sni_hostname,
        vision,
        ..
    } = outer
    else {
        unreachable!()
    };

    let xhttp = take_profile(protocol)?;
    if *vision {
        return Err(invalid("Vision cannot wrap XHTTP"));
    }
    let sni = sni_hostname
        .clone()
        .or_else(|| config.address.address().hostname().map(str::to_owned));
    Ok((xhttp, sni))
}
fn take_profile(
    protocol: &mut Box<ResolvedClientProxyConfig>,
) -> io::Result<Box<ResolvedXhttpClientConfig>> {
    let ResolvedClientProxyConfig::Xhttp(xhttp) =
        std::mem::replace(protocol.as_mut(), ResolvedClientProxyConfig::PortForward)
    else {
        return Err(invalid("XHTTP must be directly inside REALITY"));
    };
    Ok(xhttp)
}
fn outer(
    config: &ResolvedClientConfig,
    protocol: &ResolvedClientProxyConfig,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> io::Result<Outer> {
    let default_sni = config.address.address().hostname().map(str::to_owned);
    match protocol {
        ResolvedClientProxyConfig::Xhttp(xhttp) => {
            Ok(Outer::plain(config, xhttp.clone(), default_sni))
        }
        ResolvedClientProxyConfig::Tls(tls) => Outer::tls(config, tls, default_sni, client_tls),
        ResolvedClientProxyConfig::Reality { .. } => {
            Outer::reality(config, protocol.clone(), resolver, client_tls)
        }
        _ => Err(invalid("unsupported wrapper outside XHTTP")),
    }
}
fn validate_transport(config: &ResolvedClientConfig) -> io::Result<()> {
    crate::sudoku_mask::validate_resolved_client(&config.protocol, &config.transport)?;
    if config.transport == Transport::Udp {
        return Err(invalid("XHTTP requires TCP or QUIC transport"));
    }
    Ok(())
}
pub(super) fn carrier_settings(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> io::Result<CarrierSettings> {
    validate_transport(config)?;
    let mut protocol = &config.protocol;
    let mut masks = Vec::new();
    while let ResolvedClientProxyConfig::SudokuMask(mask) = protocol {
        masks.push(mask.prepare()?);
        protocol = &mask.protocol;
    }
    let layer = outer(config, protocol, resolver, client_tls)?;
    let version = version(config, &layer)?;
    let authority = authority(config, &layer.xhttp, layer.sni)?;
    Ok(CarrierSettings {
        xhttp: layer.xhttp,
        authority,
        version,
        reality: matches!(&layer.security, Security::Reality(_)),
        security: layer.security,
        suppresses_h2_alpn: layer.suppresses_h2_alpn,
        masks,
    })
}
fn version(config: &ResolvedClientConfig, layer: &Outer) -> io::Result<XhttpVersion> {
    let xhttp = &layer.xhttp;
    let tls_alpn = layer.tls_alpn;
    let version = match (config.transport.clone(), tls_alpn, xhttp.http_version) {
        (Transport::Quic, None, XhttpVersion::Auto | XhttpVersion::H3) => XhttpVersion::H3,
        (Transport::Quic, _, _) => return Err(invalid("QUIC XHTTP requires top-level H3")),
        (_, Some(version), _) => version,
        (_, None, XhttpVersion::Auto) => XhttpVersion::H1,
        (_, None, XhttpVersion::H3) => return Err(invalid("H3 requires QUIC transport")),
        (_, None, version) => version,
    };
    validate_quic(config, xhttp, version)?;
    Ok(version)
}
fn validate_quic(
    config: &ResolvedClientConfig,
    xhttp: &ResolvedXhttpClientConfig,
    version: XhttpVersion,
) -> io::Result<()> {
    if let Some(params) = &xhttp.quic_params {
        params.validate(version == XhttpVersion::H3)?;
    }
    if version == XhttpVersion::H3
        && config.quic_settings.as_ref().is_some_and(|q| {
            !q.alpn_protocols.is_unspecified() && q.alpn_protocols.clone().into_vec() != ["h3"]
        })
    {
        return Err(invalid("XHTTP QUIC ALPN must be h3"));
    }
    Ok(())
}
fn authority(
    config: &ResolvedClientConfig,
    xhttp: &ResolvedXhttpClientConfig,
    effective_sni: Option<String>,
) -> io::Result<String> {
    let authority = xhttp
        .host
        .clone()
        .filter(|host| !host.is_empty())
        .or(effective_sni)
        .unwrap_or_else(|| {
            if config.address.address().is_ipv6() {
                format!("[{}]:{}", config.address.address(), config.address.port())
            } else {
                config.address.to_string()
            }
        });
    let _: http::uri::Authority = authority.parse().map_err(io::Error::other)?;
    Ok(authority)
}
fn tls_http_version(
    version: XhttpVersion,
    tls: &ResolvedTlsClientConfig,
) -> io::Result<(XhttpVersion, &'static str)> {
    let explicit_alpn = tls.alpn_protocols.clone().into_vec();
    let version = match version {
        XhttpVersion::Auto if explicit_alpn == ["http/1.1"] => XhttpVersion::H1,
        XhttpVersion::Auto => XhttpVersion::H2,
        version => version,
    };
    let alpn = match version {
        XhttpVersion::H1 => "http/1.1",
        XhttpVersion::H2 => "h2",
        _ => return Err(invalid("H3 cannot be wrapped in TLS")),
    };
    if !explicit_alpn.is_empty() && explicit_alpn != [alpn] {
        return Err(invalid(
            "XHTTP TLS ALPN must select the configured HTTP version",
        ));
    }
    Ok((version, alpn))
}
pub(super) fn prepare_download(
    upload: &ResolvedClientConfig,
    xhttp: &ResolvedXhttpClientConfig,
    upload_version: XhttpVersion,
    resolver: Arc<dyn Resolver>,
    client_tls: ClientTls<'_>,
) -> io::Result<Option<PreparedDownloadCarrier>> {
    let Some(settings) = xhttp.download_settings.as_ref() else {
        return Ok(None);
    };
    let native_socket = needs_socket(&upload.transport, &xhttp.settings, settings);
    if !native_socket && settings.http_version.is_none() && settings.security.is_none() {
        return Ok(None);
    }
    let mut config = download_config(upload, settings)?;
    let profile = download_profile(upload, xhttp, settings, upload_version, &config);
    let outer = settings.security.as_deref().unwrap_or(&upload.protocol);
    config.protocol = install_profile(outer, profile)?;
    let carrier = carrier_settings(&config, resolver, client_tls)?;
    config.validate_quic_key_exchange(true)?;
    Ok(Some(download_carrier(
        carrier,
        native_socket.then_some(config),
    )))
}
fn download_carrier(
    carrier: CarrierSettings,
    socket_config: Option<ResolvedClientConfig>,
) -> PreparedDownloadCarrier {
    PreparedDownloadCarrier {
        authority: carrier.authority,
        version: carrier.version,
        security: carrier.security,
        suppresses_h2_alpn: carrier.suppresses_h2_alpn,
        masks: carrier.masks,
        socket_config,
    }
}
type DownloadSettings = XhttpDownloadSettings<ResolvedClientProxyConfig>;
fn download_config(
    upload: &ResolvedClientConfig,
    settings: &DownloadSettings,
) -> io::Result<ResolvedClientConfig> {
    let mut config = upload.clone();
    config.address = settings.address.clone();
    config.transport = download_transport(&upload.transport, settings);
    config.tcp_settings = settings
        .tcp_settings
        .clone()
        .or_else(|| upload.tcp_settings.clone())
        .filter(|_| config.transport == Transport::Tcp);
    config.quic_settings = settings
        .quic_settings
        .clone()
        .or_else(|| upload.quic_settings.clone())
        .filter(|_| config.transport == Transport::Quic);
    validate_download(&config, settings)?;
    Ok(config)
}
fn validate_download(config: &ResolvedClientConfig, settings: &DownloadSettings) -> io::Result<()> {
    if settings.quic_settings.is_some() && config.transport != Transport::Quic
        || settings.tcp_settings.is_some() && config.transport != Transport::Tcp
    {
        return Err(invalid(
            "XHTTP download socket settings must match its transport",
        ));
    }
    Ok(())
}
fn download_profile(
    upload: &ResolvedClientConfig,
    xhttp: &ResolvedXhttpClientConfig,
    settings: &DownloadSettings,
    upload_version: XhttpVersion,
    config: &ResolvedClientConfig,
) -> ResolvedXhttpClientConfig {
    let mut profile = xhttp.clone();
    profile.download_settings = None;
    profile.xmux.clone_from(&settings.xmux);
    profile.quic_params.clone_from(&settings.quic_params);
    profile.host = settings.host.clone().or_else(|| xhttp.host.clone());
    profile.http_version = settings.http_version.unwrap_or_else(|| {
        if upload.transport != config.transport || settings.security.is_some() {
            XhttpVersion::Auto
        } else {
            upload_version
        }
    });
    profile
}
fn install_profile(
    outer: &ResolvedClientProxyConfig,
    profile: ResolvedXhttpClientConfig,
) -> io::Result<ResolvedClientProxyConfig> {
    let mut result = outer.clone();
    let mut layer = &mut result;
    loop {
        layer = match layer {
            ResolvedClientProxyConfig::SudokuMask(mask) => &mut mask.protocol,
            ResolvedClientProxyConfig::Tls(tls) => &mut tls.protocol,
            ResolvedClientProxyConfig::Reality { protocol, .. } => protocol,
            ResolvedClientProxyConfig::Xhttp(_)
            | ResolvedClientProxyConfig::Direct { .. }
            | ResolvedClientProxyConfig::PortForward => {
                *layer = ResolvedClientProxyConfig::Xhttp(Box::new(profile));
                return Ok(result);
            }
            _ => return Err(invalid("invalid XHTTP download security")),
        };
    }
}
