use super::*;
pub(in crate::config) fn source_xhttp(
    protocol: &ClientProxyConfig,
) -> Option<&crate::config::types::xhttp::XhttpClientConfig> {
    match protocol {
        ClientProxyConfig::Xhttp(config) => Some(config),
        ClientProxyConfig::Tls(config) => source_xhttp(&config.protocol),
        ClientProxyConfig::Reality { protocol, .. }
        | ClientProxyConfig::ShadowTls { protocol, .. } => source_xhttp(protocol),
        ClientProxyConfig::Websocket(config) => source_xhttp(&config.protocol),
        ClientProxyConfig::SudokuMask(config) => source_xhttp(&config.protocol),
        _ => None,
    }
}

pub(super) fn normalize_fingerprints(
    fingerprints: &mut NoneOrSome<String>,
    peer: &str,
) -> std::io::Result<()> {
    if !fingerprints.is_unspecified() && fingerprints.is_empty() {
        println!("WARNING: {peer} fingerprints provided but empty, defaulting to 'any'");
    }

    if fingerprints.iter().any(|fp| fp == "any") {
        *fingerprints = NoneOrSome::Unspecified;
    } else {
        crate::rustls_config_util::process_fingerprints(&fingerprints.clone().into_vec())?;
    }

    Ok(())
}

/// Validates Reality private_key to ensure it's a valid base64url-encoded X25519 key.
pub(super) fn validate_reality_private_key(
    private_key: &str,
    target_name: &str,
) -> std::io::Result<()> {
    decode_private_key(private_key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "REALITY target '{}': invalid private_key: {}",
                target_name, e
            ),
        )
    })?;

    Ok(())
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

fn check_short_id(short_id: &str, field: &str) -> std::io::Result<()> {
    if short_id.len() > 16 {
        return Err(invalid(format!(
            "{field} is too long: '{short_id}' ({} chars, max 16)",
            short_id.len()
        )));
    }
    if !short_id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid(format!(
            "{field} contains non-hexadecimal characters: '{short_id}'. Only 0-9, a-f, and A-F are allowed."
        )));
    }
    Ok(())
}

pub(super) fn validate_reality_client_short_id(short_id: &str) -> std::io::Result<()> {
    check_short_id(short_id, "Reality client short_id")?;
    decode_short_id(short_id)
        .map_err(|e| invalid(format!("Reality client short_id decode failed: {e}")))?;
    Ok(())
}

pub(super) fn validate_reality_server_short_ids(
    short_ids: &OneOrSome<String>,
    target_name: &str,
) -> std::io::Result<()> {
    let is_default = match short_ids {
        OneOrSome::One(id) => id == DEFAULT_REALITY_SHORT_ID,
        OneOrSome::Some(ids) => ids.len() == 1 && ids[0] == DEFAULT_REALITY_SHORT_ID,
    };

    if is_default {
        log::warn!(
            "Reality server '{}' using default short_ids (all zeros). \
             For better security in production, configure explicit short_ids.",
            target_name
        );
    }

    for (i, id) in short_ids.iter().enumerate() {
        check_short_id(
            id,
            &format!("REALITY target '{target_name}': short_ids[{i}]"),
        )?;
    }
    Ok(())
}

fn vision_error(source: &str, protocol: &str) -> std::io::Error {
    invalid(format!(
        "{source} client config has vision=true but inner protocol is {protocol} (not VLESS). \
        Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
        Either set vision=false or change the inner protocol to VLESS."
    ))
}

fn native_vision_error() -> std::io::Error {
    invalid(
        "Native VLESS encryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
    )
}

pub(crate) fn validate_client_vision_protocol(
    enabled: bool,
    protocol: &ClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !enabled {
        return Ok(());
    }
    match protocol {
        ClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(native_vision_error())
        }
        ClientProxyConfig::Vless { .. } => Ok(()),
        other => Err(vision_error(config_type, other.protocol_name())),
    }
}

pub(crate) fn validate_resolved_client_vision_protocol(
    enabled: bool,
    protocol: &ResolvedClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !enabled {
        return Ok(());
    }
    match protocol {
        ResolvedClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(native_vision_error())
        }
        ResolvedClientProxyConfig::Vless { .. } => Ok(()),
        other => Err(vision_error(config_type, other.protocol_name())),
    }
}
