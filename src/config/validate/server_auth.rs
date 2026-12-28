use super::*;
pub(super) fn validate_server_certificates(
    cert: &str,
    key: &str,
    ca: &NoneOrSome<String>,
    source: Option<&std::sync::Arc<crate::certificates::Source>>,
) -> std::io::Result<()> {
    crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity {
            cert_bytes: cert.as_bytes(),
            key_bytes: key.as_bytes(),
            source,
        },
        crate::rustls_config_util::ServerTlsSettings {
            ca_cert_bytes: ca.iter().map(|pem| pem.as_bytes().to_vec()).collect(),
            alpn_protocols: &[],
            client_fingerprints: &[],
            key_exchange_groups: &Default::default(),
        },
    )
    .map(|_| ())
}

pub(super) fn validate_client_certificates(
    cert: Option<&str>,
    key: Option<&str>,
) -> std::io::Result<()> {
    if let (Some(cert), Some(key)) = (cert, key) {
        crate::rustls_config_util::try_create_client_config(
            crate::rustls_config_util::ClientTlsSettings {
                verify_webpki: false,
                server_fingerprints: vec![],
                alpn_protocols: vec![],
                enable_sni: true,
                client_key_and_cert: Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
                tls13_only: false,
                key_exchange_groups: &Default::default(),
            },
        )?;
    }
    Ok(())
}

pub(super) fn validate_vmess_cipher(cipher: &str) -> std::io::Result<()> {
    crate::vmess::DataCipher::try_from(cipher).map(|_| ())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerProtocolContext {
    NetworkTcp,
    NetworkTls,
    Stream,
    Tls,
    Quic,
}

pub(crate) fn validate_server_vision(
    vision: bool,
    protocol: &ServerProxyConfig,
) -> std::io::Result<()> {
    if vision
        && matches!(protocol, ServerProxyConfig::Vless { decryption, .. } if !decryption.is_disabled())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Native VLESS decryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
        ));
    }
    if vision && !matches!(protocol, ServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Server Vision requires VLESS as the inner protocol",
        ));
    }
    Ok(())
}

pub(crate) fn validate_resolved_server_vision(
    vision: bool,
    protocol: &ResolvedServerProxyConfig,
) -> std::io::Result<()> {
    if vision
        && matches!(protocol, ResolvedServerProxyConfig::Vless { decryption, .. } if !decryption.is_disabled())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Native VLESS decryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
        ));
    }
    if vision && !matches!(protocol, ResolvedServerProxyConfig::Vless { .. }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Server Vision requires VLESS as the inner protocol",
        ));
    }
    Ok(())
}

pub(super) fn validate_nonempty_secret(secret: &str, protocol: &str) -> std::io::Result<()> {
    if secret.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{protocol} server password must not be empty"),
        ));
    }
    Ok(())
}

use crate::config::types::vless::{VlessEncryptionLimits, VlessEncryptionSetting};
use ServerProxyConfig as Proxy;
use std::io;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(super) fn validate_server_auth(protocol: &Proxy) -> io::Result<()> {
    match protocol {
        Proxy::Http { username, password } if username.is_some() || password.is_some() => {
            validate_nonempty_secret(password.as_deref().unwrap_or_default(), "HTTP")
        }
        Proxy::Socks {
            username, password, ..
        }
        | Proxy::Mixed {
            username, password, ..
        } => validate_socks(username.as_deref(), password.as_deref()),
        Proxy::Snell { password, .. } => validate_nonempty_secret(password, &protocol.to_string()),
        Proxy::Shadowsocks { config, .. } => validate_server_key(config),
        other => validate_managed_auth(other),
    }
}
fn validate_socks(username: Option<&str>, password: Option<&str>) -> io::Result<()> {
    if username.is_none() && password.is_none() {
        return Ok(());
    }
    let valid = |value: Option<&str>| (1..=255).contains(&value.unwrap_or_default().len());
    if !valid(username) || !valid(password) {
        return Err(invalid(
            "SOCKS/mixed server authentication requires a username and password of 1-255 bytes each",
        ));
    }
    Ok(())
}
fn validate_server_key(config: &ShadowsocksConfig) -> io::Result<()> {
    if let ShadowsocksConfig::Legacy { password, .. } = config {
        validate_nonempty_secret(password, "Shadowsocks")?;
    }
    config.validate_server_key()?;
    Ok(())
}

fn validate_managed_auth(protocol: &Proxy) -> io::Result<()> {
    match protocol {
        Proxy::Anytls {
            users,
            managed_users,
            fallback,
            ..
        } => validate_anytls_users(users.as_ref(), *managed_users, fallback.as_ref()),
        Proxy::Naiveproxy {
            users,
            managed_users,
            ..
        } => validate_naive_users(users.as_ref(), *managed_users),
        other => validate_password_auth(other),
    }
}
fn validate_password_auth(protocol: &Proxy) -> io::Result<()> {
    match protocol {
        Proxy::TuicV5 {
            uuid,
            password,
            managed_users,
            ..
        } => validate_tuic_auth(uuid.as_deref(), password.as_deref(), *managed_users),
        Proxy::Hysteria2 {
            password,
            managed_users,
            ..
        } => validate_password_source(password.as_deref(), *managed_users, "Hysteria2"),
        other => validate_trojan_auth(other),
    }
}
fn validate_trojan_auth(protocol: &Proxy) -> io::Result<()> {
    if let Proxy::Trojan {
        password,
        managed_users,
        shadowsocks,
    } = protocol
    {
        validate_password_source(password.as_deref(), *managed_users, "Trojan")?;
        if let Some(ShadowsocksConfig::Legacy { password, .. }) = shadowsocks {
            validate_nonempty_secret(password, "Trojan Shadowsocks")?;
        }
    }
    Ok(())
}

pub(super) fn validate_tuic_auth(
    uuid: Option<&str>,
    password: Option<&str>,
    managed: bool,
) -> std::io::Result<()> {
    match (uuid, password, managed) {
        (Some(uuid), Some(password), false) => {
            parse_uuid(uuid)?;
            validate_nonempty_secret(password, "TUIC")
        }
        (None, None, true) => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TUIC requires either uuid and password, or managed_users",
        )),
    }
}

pub(super) fn validate_password_source(
    password: Option<&str>,
    managed: bool,
    protocol: &str,
) -> std::io::Result<()> {
    match (password, managed) {
        (Some(password), false) => validate_nonempty_secret(password, protocol),
        (None, true) => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{protocol} requires exactly one of password or managed_users"),
        )),
    }
}

pub(super) fn validate_managed_inbounds(
    control: &crate::config::ControlConfig,
    servers: &[ServerConfig],
) -> std::io::Result<()> {
    if control
        .listeners
        .iter()
        .any(|listener| listener.management_api)
        || !servers
            .iter()
            .any(|server| has_managed_users(&server.protocol))
    {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "managed inbounds require management_api on a Unix control socket",
    ))
}

pub(super) fn has_managed_users(protocol: &ServerProxyConfig) -> bool {
    match protocol {
        ServerProxyConfig::Vless { managed_users, .. }
        | ServerProxyConfig::Trojan { managed_users, .. }
        | ServerProxyConfig::Vmess { managed_users, .. }
        | ServerProxyConfig::Anytls { managed_users, .. }
        | ServerProxyConfig::Naiveproxy { managed_users, .. }
        | ServerProxyConfig::Hysteria2 { managed_users, .. }
        | ServerProxyConfig::TuicV5 { managed_users, .. } => *managed_users,
        ServerProxyConfig::Xhttp(config) => has_managed_users(&config.protocol),
        ServerProxyConfig::SudokuMask(config) => has_managed_users(&config.protocol),
        ServerProxyConfig::Websocket { targets } => targets
            .iter()
            .any(|target| has_managed_users(&target.protocol)),
        other => managed_tls(other),
    }
}
fn managed_tls(protocol: &Proxy) -> bool {
    match protocol {
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => tls_targets
            .values()
            .chain(default_tls_target.iter().map(Box::as_ref))
            .map(|target| &target.protocol)
            .chain(shadowtls_targets.values().map(|target| &target.protocol))
            .chain(reality_targets.values().map(|target| &target.protocol))
            .any(has_managed_users),
        _ => false,
    }
}

pub(super) fn validate_naive_users(
    users: Option<&OneOrSome<NaiveUserConfig>>,
    managed: bool,
) -> std::io::Result<()> {
    match (users, managed) {
        (None, true) => Ok(()),
        (Some(users), false) if users.iter().next().is_some() => {
            for user in users.iter() {
                validate_nonempty_secret(&user.password, "NaiveProxy")?;
            }
            Ok(())
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NaiveProxy requires exactly one of a nonempty users list or managed_users",
        )),
    }
}

pub(super) fn validate_anytls_users(
    users: Option<&OneOrSome<AnyTlsUserConfig>>,
    managed: bool,
    fallback: Option<&NetLocation>,
) -> std::io::Result<()> {
    let message = match (users, managed, fallback.is_some()) {
        (Some(users), false, _) => {
            for user in users.iter() {
                validate_nonempty_secret(&user.password, "AnyTLS")?;
            }
            return Ok(());
        }
        (None, true, false) => return Ok(()),
        (None, true, true) => "AnyTLS managed_users does not support authentication fallback",
        _ => "AnyTLS requires exactly one of users or managed_users",
    };
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message,
    ))
}

pub(super) fn validate_vless_users(
    user_id: Option<&str>,
    managed: bool,
    fallback: Option<&NetLocation>,
) -> std::io::Result<()> {
    match (user_id, managed, fallback.is_some()) {
        (Some(user_id), false, _) => parse_uuid(user_id).map(|_| ()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid VLESS user_id UUID",
            )
        }),
        (None, true, false) => Ok(()),
        (None, true, true) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS managed_users does not support authentication fallback",
        )),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS requires exactly one of user_id or managed_users",
        )),
    }
}

pub(super) fn validate_server_proxy_scalars(
    proxy: &mut Proxy,
    context: ServerProtocolContext,
) -> io::Result<()> {
    validate_server_auth(proxy)?;
    check_context(proxy, context)?;
    match proxy {
        Proxy::SudokuMask(c) => {
            c.prepare()?;
        }
        Proxy::Xhttp(c) => c.validate()?,
        Proxy::HttpRouter(c) => c.validate()?,
        Proxy::Anytls {
            padding_scheme: Some(lines),
            ..
        } => {
            crate::anytls::PaddingFactory::new(lines.join("\n").as_bytes())
                .map_err(io::Error::other)?;
        }
        other => validate_cipher(other)?,
    }
    Ok(())
}
fn check_context(proxy: &Proxy, context: ServerProtocolContext) -> io::Result<()> {
    use ServerProtocolContext::{NetworkTls, Quic, Tls};
    match proxy {
        Proxy::Wireguard(_) => Err(crate::config::types::wireguard::invalid(
            "WireGuard requires a top-level server protocol",
        )),
        Proxy::Hysteria2 { .. } | Proxy::TuicV5 { .. } if context != Quic => Err(invalid(format!(
            "{proxy} requires a top-level QUIC listener"
        ))),
        Proxy::Naiveproxy { .. } if !matches!(context, Tls | NetworkTls) => Err(invalid(
            "NaiveProxy must be used inside a TLS or Reality protocol. Configure it as the inner protocol of tls: or reality: targets.",
        )),
        _ => check_router_context(proxy, context),
    }
}

fn check_router_context(proxy: &Proxy, context: ServerProtocolContext) -> io::Result<()> {
    use ServerProtocolContext::{NetworkTcp, NetworkTls};
    match proxy {
        Proxy::HttpRouter(_) if !matches!(context, NetworkTcp | NetworkTls) => Err(invalid(
            "http_router requires TCP or a terminating TLS target on TCP",
        )),
        Proxy::Tls {
            passthrough_targets,
            ..
        } if !passthrough_targets.is_empty() && context != NetworkTcp => Err(invalid(
            "passthrough_targets requires a top-level TCP listener",
        )),
        _ => Ok(()),
    }
}

fn validate_cipher(proxy: &Proxy) -> io::Result<()> {
    match proxy {
        Proxy::Trojan {
            shadowsocks: Some(ShadowsocksConfig::Aead2022 { .. }),
            ..
        } => {
            return Err(invalid("Trojan does not support shadowsocks 2022 ciphers"));
        }
        Proxy::Snell { cipher, .. } => {
            if cipher.starts_with("2022-blake3-") {
                return Err(invalid("Snell does not support shadowsocks 2022 ciphers"));
            }
            crate::shadowsocks::ShadowsocksCipher::try_from(cipher.as_str())?;
        }
        other => validate_uuid_protocol(other)?,
    }
    Ok(())
}
fn validate_uuid_protocol(proxy: &Proxy) -> io::Result<()> {
    if let Proxy::Vmess {
        user_id,
        cipher,
        managed_users,
        ..
    } = proxy
    {
        return validate_vmess(user_id.as_deref(), *managed_users, cipher);
    }
    validate_vless(proxy)
}

fn validate_vless(proxy: &Proxy) -> io::Result<()> {
    if let Proxy::Vless {
        user_id,
        managed_users,
        decryption,
        vision,
        encryption_limits,
        fallback,
        ..
    } = proxy
    {
        validate_vless_users(user_id.as_deref(), *managed_users, fallback.as_ref())?;
        validate_decryption(decryption, *vision, *encryption_limits, fallback.as_ref())?;
    }
    Ok(())
}
fn validate_vmess(user: Option<&str>, managed: bool, cipher: &str) -> io::Result<()> {
    match (user, managed) {
        (Some(id), false) => {
            parse_uuid(id).map_err(|_| invalid("invalid VMess user_id UUID"))?;
        }
        (None, true) => {}
        _ => {
            return Err(invalid(
                "VMess requires exactly one of user_id or managed_users",
            ));
        }
    }
    validate_vmess_cipher(cipher)
}
fn validate_decryption(
    decryption: &VlessEncryptionSetting,
    vision: bool,
    limits: Option<VlessEncryptionLimits>,
    fallback: Option<&NetLocation>,
) -> io::Result<()> {
    if decryption.is_disabled() {
        if vision || limits.is_some() {
            return Err(invalid(
                "VLESS-level vision and encryption_limits require native decryption; for legacy Vision move vision: true to TLS/REALITY (older versions ignored it on VLESS)",
            ));
        }
        return Ok(());
    }
    if fallback.is_some() {
        return Err(invalid("Native VLESS decryption does not support fallback"));
    }
    crate::vless::encryption::ServerEncryption::new(
        decryption.as_str(),
        limits.unwrap_or_default(),
    )?;
    Ok(())
}
