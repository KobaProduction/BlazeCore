use super::*;
use crate::config::types::{
    ClientQuicConfig,
    client::{TlsClientConfig, WebsocketClientConfig},
    vless::VlessEncryptionSetting,
};
use ClientProxyConfig as Proxy;
use std::io::{self, Error, ErrorKind};

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}

pub(super) fn validate_client_proxy_structure(config: &Proxy) -> io::Result<()> {
    let Some(inner) = inner_protocol(config)? else {
        return Ok(());
    };
    if inner.is_direct() {
        return Err(invalid("direct cannot be used as an inner proxy protocol"));
    }
    if inner.is_native_quic() {
        return Err(invalid(
            "native QUIC cannot be used as an inner proxy protocol",
        ));
    }
    if inner.is_wireguard() {
        return Err(invalid(
            "WireGuard cannot be used as an inner proxy protocol",
        ));
    }
    validate_client_proxy_structure(inner)
}

fn inner_protocol(config: &Proxy) -> io::Result<Option<&Proxy>> {
    Ok(match config {
        Proxy::SudokuMask(c) => Some(&c.protocol),
        Proxy::Tls(tls) => Some(tls_inner(tls)?),
        Proxy::Reality {
            vision, protocol, ..
        } => {
            validate_client_vision_protocol(*vision, protocol, "Reality")?;
            Some(protocol)
        }
        Proxy::ShadowTls { protocol, .. } => Some(protocol),
        Proxy::Websocket(c) => Some(&c.protocol),
        Proxy::Xhttp(c) => {
            c.validate()?;
            Some(&c.protocol)
        }
        _ => None,
    })
}

pub(in crate::config) fn prepare_client_config(
    mut client_config: ClientConfig,
    has_carrier: bool,
) -> std::io::Result<ClientConfig> {
    #[cfg(test)]
    tests::CLIENT_VALIDATIONS.with(|count| count.set(count.get() + 1));
    crate::sudoku_mask::validate_client(&client_config.protocol, &client_config.transport)?;
    client_config.validate_quic_key_exchange(true)?;
    crate::quic_client::validate(&client_config, true)?;
    prepare_device(&mut client_config, has_carrier)?;
    Ok(client_config)
}
fn prepare_device(client_config: &mut ClientConfig, has_carrier: bool) -> io::Result<()> {
    if let ClientProxyConfig::Wireguard(config) = &mut client_config.protocol {
        if client_config.transport != Transport::Udp
            || client_config.tcp_settings.is_some()
            || client_config.quic_settings.is_some()
        {
            return Err(crate::config::types::wireguard::invalid(
                "WireGuard requires UDP transport without TCP/QUIC socket settings",
            ));
        }
        let interface = client_config.bind_interface.clone().into_option();
        config.validate_device_with_carrier(
            &client_config.address,
            interface.as_deref(),
            has_carrier,
        )?;
    }
    Ok(())
}
pub(in crate::config) fn finish_client_config(
    mut client_config: ClientConfig,
    carrier: Option<ResolvedClientChain>,
    named_pems: &NamedPems,
    global_limits: GlobalLimits,
    browser: &Dialer,
) -> std::io::Result<ResolvedClientConfig> {
    check_transport(&mut client_config, carrier.as_ref(), named_pems)?;
    check_protocol(&mut client_config, named_pems)?;
    let mut client_config = crate::config::lower::client(client_config, carrier);
    if crate::xhttp::connector::contains(&client_config.protocol) {
        crate::xhttp::connector::preflight(
            &mut client_config,
            std::sync::Arc::new(crate::resolver::NativeResolver::new()),
            global_limits,
            browser,
        )?;
    }

    Ok(client_config)
}

fn tls_inner(tls: &TlsClientConfig) -> io::Result<&Proxy> {
    tls.key_exchange_groups.validate_vision(tls.vision)?;
    validate_client_vision_protocol(tls.vision, &tls.protocol, "TLS")?;
    Ok(&tls.protocol)
}
fn check_carrier(carrier: Option<&ResolvedClientChain>) -> io::Result<()> {
    if let Some(chain) = carrier
        && !crate::config::composition::supports_udp(&chain.hops)?
    {
        return Err(crate::config::types::wireguard::invalid(
            "WireGuard peer_client_chain does not support UDP",
        ));
    }
    Ok(())
}
fn check_transport(
    client_config: &mut ClientConfig,
    carrier: Option<&ResolvedClientChain>,
    named_pems: &NamedPems,
) -> io::Result<()> {
    check_carrier(carrier)?;
    if client_config.transport != Transport::Tcp && client_config.tcp_settings.is_some() {
        return Err(invalid(
            "TCP transport is not selected but TCP settings specified",
        ));
    }
    if let Some(quic) = &mut client_config.quic_settings {
        if client_config.transport != Transport::Quic {
            return Err(invalid(
                "QUIC transport is not selected but QUIC settings specified",
            ));
        }
        prepare_quic(quic, named_pems, CLIENT_PAIR)?;
    }
    Ok(())
}

const CLIENT_PAIR: &str =
    "Both client cert and key have to be specified, or both have to be omitted";
fn prepare_quic(
    quic: &mut ClientQuicConfig,
    pems: &NamedPems,
    message: &'static str,
) -> io::Result<()> {
    prepare_credentials(
        &mut quic.cert,
        &mut quic.key,
        &mut quic.server_fingerprints,
        pems,
        message,
    )
}
fn prepare_credentials(
    cert: &mut Option<String>,
    key: &mut Option<String>,
    fingerprints: &mut NoneOrSome<String>,
    pems: &NamedPems,
    message: &'static str,
) -> io::Result<()> {
    embed_optional_pem_from_map(cert, pems)?;
    embed_optional_pem_from_map(key, pems)?;
    if cert.is_none() != key.is_none() {
        return Err(invalid(message));
    }
    normalize_fingerprints(fingerprints, "Server")?;
    validate_client_certificates(cert.as_deref(), key.as_deref())
}
fn check_protocol(client_config: &mut ClientConfig, named_pems: &NamedPems) -> io::Result<()> {
    #[cfg(not(any(
        windows,
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    )))]
    if client_config.bind_interface.is_one() {
        return Err(invalid(
            "bind_interface is only available on Android, Fuchsia, Linux or Windows.",
        ));
    }

    validate_client_proxy_structure(&client_config.protocol)?;
    validate_client_proxy_config(
        &mut client_config.protocol,
        named_pems,
        &client_config.address,
        client_config.address.address().hostname(),
    )
}
#[cfg(test)]
pub(super) fn resolve_client_config(
    client: ClientConfig,
    carrier: Option<ResolvedClientChain>,
    pems: &NamedPems,
    limits: GlobalLimits,
) -> std::io::Result<ResolvedClientConfig> {
    let has_carrier = matches!(&client.protocol,ClientProxyConfig::Wireguard(config) if config.peer_client_chain.is_some());
    finish_client_config(
        prepare_client_config(client, has_carrier)?,
        carrier,
        pems,
        limits,
        &Dialer::Native,
    )
}

pub(super) fn validate_client_proxy_config(
    client_proxy_config: &mut ClientProxyConfig,
    named_pems: &NamedPems,
    hop_address: &NetLocation,
    default_sni: Option<&str>,
) -> std::io::Result<()> {
    let context = Hop {
        pems: named_pems,
        address: hop_address,
    };
    context.validate(client_proxy_config, default_sni)
}

struct Hop<'a> {
    pems: &'a NamedPems,
    address: &'a NetLocation,
}
impl Hop<'_> {
    fn validate(&self, proxy: &mut Proxy, sni: Option<&str>) -> io::Result<()> {
        match proxy {
            Proxy::SudokuMask(c) => {
                c.prepare()?;
                self.validate(&mut c.protocol, sni)
            }
            Proxy::Websocket(c) => self.websocket(c),
            Proxy::Xhttp(c) => self.xhttp(c),
            Proxy::Tls(c) => self.tls(c, sni),
            Proxy::ShadowTls {
                protocol,
                sni_hostname,
                ..
            } => {
                let name = sni_hostname.as_deref().or(sni);
                name.map(validate_sni).transpose()?;
                self.validate(protocol, None)
            }
            other => self.endpoint(other, sni),
        }
    }

    fn xhttp(&self, c: &mut crate::config::types::xhttp::XhttpClientConfig) -> io::Result<()> {
        c.validate()?;
        if let Some(download) = &mut c.download_settings {
            validate_xhttp_download_security(download, self.pems)?;
        }
        self.validate(&mut c.protocol, None)
    }
    fn tls(&self, tls: &mut TlsClientConfig, sni: Option<&str>) -> io::Result<()> {
        validate_tls_client_name(&tls.sni_hostname, sni, self.address)?;
        prepare_credentials(
            &mut tls.cert,
            &mut tls.key,
            &mut tls.server_fingerprints,
            self.pems,
            CLIENT_PAIR,
        )?;
        self.validate(&mut tls.protocol, None)
    }

    fn websocket(&self, c: &mut WebsocketClientConfig) -> io::Result<()> {
        crate::websocket::validate_early_data(
            c.matching_path.as_deref(),
            c.matching_headers.as_ref(),
            c.max_early_data,
            c.early_data_header_name.as_deref(),
            false,
        )?;
        self.validate(&mut c.protocol, None)
    }

    fn endpoint(&self, proxy: &mut Proxy, sni: Option<&str>) -> io::Result<()> {
        let Proxy::Reality {
            public_key,
            mldsa65_verify,
            fingerprint,
            short_id,
            sni_hostname,
            protocol,
            ..
        } = proxy
        else {
            return validate_credentials(proxy);
        };
        if fingerprint.is_some_and(|profile| !profile.supports_reality()) {
            return Err(invalid(
                "REALITY fingerprint must offer an X25519-based TLS 1.3 share",
            ));
        }
        let name = sni_hostname.as_deref().or(sni);
        check_reality(public_key, mldsa65_verify.as_deref(), name, short_id)?;
        self.validate(protocol, None)
    }
}

fn check_reality(
    key: &str,
    verify: Option<&str>,
    name: Option<&str>,
    short_id: &str,
) -> io::Result<()> {
    crate::reality::decode_public_key(key).map_err(Error::other)?;
    if let Some(key) = verify {
        crate::reality::decode_mldsa65_verify(key)?;
    }
    let sni = name.ok_or_else(|| invalid("REALITY client requires sni_hostname"))?;
    crate::reality::parse_server_name(sni)?;
    validate_reality_client_short_id(short_id)?;
    if short_id == DEFAULT_REALITY_SHORT_ID {
        log::warn!(
            "Reality client using default short_id (all zeros). For better security in production, configure an explicit short_id that matches your server."
        );
    }
    Ok(())
}

fn validate_credentials(proxy: &mut Proxy) -> io::Result<()> {
    match proxy {
        Proxy::Socks {
            username, password, ..
        } => crate::socks_handler::validate_socks_client_credentials(
            username.as_deref(),
            password.as_deref(),
        )?,
        Proxy::Shadowsocks { config, .. } => config.validate_keys()?,
        Proxy::Vmess {
            user_id, cipher, ..
        } => {
            parse_uuid(user_id)?;
            validate_vmess_cipher(cipher)?;
        }
        _ => return validate_encryption(proxy),
    }
    Ok(())
}

fn validate_padding(lines: &[String]) -> io::Result<()> {
    crate::anytls::PaddingFactory::new(lines.join("\n").as_bytes()).map_err(Error::other)?;
    Ok(())
}
fn validate_encryption(proxy: &Proxy) -> io::Result<()> {
    match proxy {
        Proxy::Vless {
            user_id,
            encryption,
            vision,
            h2mux,
            ..
        } => validate_vless(user_id, encryption, *vision, h2mux.as_ref())?,
        Proxy::Snell {
            config: ShadowsocksConfig::Aead2022 { .. },
            ..
        } => return Err(invalid("Snell does not support shadowsocks 2022 ciphers")),
        Proxy::Anytls {
            padding_scheme: Some(lines),
            ..
        } => validate_padding(lines)?,
        _ => {}
    }
    Ok(())
}
fn validate_vless(
    user_id: &str,
    encryption: &VlessEncryptionSetting,
    vision: bool,
    mux: Option<&crate::config::types::client::H2MuxConfig>,
) -> io::Result<()> {
    parse_uuid(user_id)?;
    if encryption.is_disabled() {
        if vision {
            return Err(invalid(
                "VLESS-level vision: true requires native encryption; for legacy Vision move vision: true to TLS/REALITY (older versions ignored it on VLESS)",
            ));
        }
        return Ok(());
    }
    if vision && mux.is_some() {
        return Err(invalid("Native VLESS Vision does not support H2MUX"));
    }
    crate::vless::encryption::ClientEncryption::new(encryption.as_str())?;
    Ok(())
}
pub(super) fn validate_xhttp_download_security(
    download: &mut crate::config::types::xhttp::XhttpDownloadSettings<ClientProxyConfig>,
    named_pems: &NamedPems,
) -> std::io::Result<()> {
    if let Some(security) = &mut download.security {
        validate_client_proxy_config(
            security,
            named_pems,
            &download.address,
            download.address.address().hostname(),
        )?;
    }
    if let Some(quic) = &mut download.quic_settings {
        prepare_quic(
            quic,
            named_pems,
            "XHTTP QUIC download requires both client cert and key",
        )?;
    }
    Ok(())
}

pub(super) fn validate_tls_client_name(
    configured: &NoneOrOne<String>,
    default_sni: Option<&str>,
    hop_address: &NetLocation,
) -> std::io::Result<()> {
    let sni = match configured {
        NoneOrOne::Unspecified => default_sni,
        NoneOrOne::None => None,
        NoneOrOne::One(sni) => Some(sni.as_str()),
    };
    if let Some(sni) = sni {
        validate_sni(sni)
    } else {
        crate::tcp::tcp_client_handler_factory::tls_verification_name(None, hop_address).map(|_| ())
    }
}

pub(super) fn validate_sni(sni: &str) -> std::io::Result<()> {
    rustls::pki_types::ServerName::try_from(sni)
        .map(|_| ())
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid TLS server name")
        })
}
