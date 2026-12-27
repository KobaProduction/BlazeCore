use super::{ServerProxyConfig, Transport, XhttpServerConfig, XhttpVersion, invalid};
use crate::config::{
    RealityServerConfig, ResolvedServerProxyConfig as Resolved, ShadowTlsServerConfig,
    TlsServerConfig,
};
use std::io;

pub(crate) fn contains_resolved_server(protocol: &Resolved) -> bool {
    match protocol {
        Resolved::SudokuMask(config) => contains_resolved_server(&config.protocol),
        Resolved::Xhttp(_) => true,
        Resolved::Tls { .. } => resolved_tls_contains(protocol),
        Resolved::Websocket { targets } => targets
            .iter()
            .any(|target| contains_resolved_server(&target.protocol)),
        _ => false,
    }
}

fn resolved_tls_contains(protocol: &Resolved) -> bool {
    let Resolved::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        return false;
    };
    let tls = tls_targets
        .values()
        .chain(default_tls_target.as_deref())
        .map(|t| &t.protocol);
    let shadow = shadowtls_targets.values().map(|t| &t.protocol);
    let reality = reality_targets.values().map(|t| &t.protocol);
    tls.chain(shadow)
        .chain(reality)
        .any(contains_resolved_server)
}

pub(crate) fn contains_server(protocol: &ServerProxyConfig) -> bool {
    match protocol {
        ServerProxyConfig::SudokuMask(config) => contains_server(&config.protocol),
        ServerProxyConfig::Xhttp(_) => true,
        ServerProxyConfig::Tls { .. } => tls_contains(protocol),
        ServerProxyConfig::Websocket { targets } => {
            targets.iter().any(|t| contains_server(&t.protocol))
        }
        _ => false,
    }
}

fn tls_contains(protocol: &ServerProxyConfig) -> bool {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        return false;
    };
    let tls = tls_targets
        .values()
        .chain(default_tls_target.as_deref())
        .map(|t| &t.protocol);
    let shadow = shadowtls_targets.values().map(|t| &t.protocol);
    let reality = reality_targets.values().map(|t| &t.protocol);
    tls.chain(shadow).chain(reality).any(contains_server)
}

fn validate_wrapper(protocol: &ServerProxyConfig, transport: &Transport) -> io::Result<()> {
    match protocol {
        ServerProxyConfig::Tls { .. }
            if *transport == Transport::Quic && contains_server(protocol) =>
        {
            Err(invalid("QUIC XHTTP must be a top-level protocol"))
        }
        ServerProxyConfig::Websocket { .. } if contains_server(protocol) => {
            Err(invalid("WebSocket cannot wrap XHTTP"))
        }
        _ => Ok(()),
    }
}

pub(crate) fn validate_server_transport(
    protocol: &ServerProxyConfig,
    transport: &Transport,
) -> io::Result<()> {
    crate::sudoku_mask::validate_server(protocol, transport)?;
    validate_wrapper(protocol, transport)?;
    match protocol {
        ServerProxyConfig::SudokuMask(config) => {
            validate_server_transport(&config.protocol, transport)?
        }
        ServerProxyConfig::Xhttp(config) => validate_version(config, transport)?,
        ServerProxyConfig::Tls { .. } => validate_tls(protocol, transport)?,
        ServerProxyConfig::Websocket { targets } => {
            for target in targets.iter() {
                validate_server_transport(&target.protocol, transport)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_version(config: &XhttpServerConfig, transport: &Transport) -> io::Result<()> {
    let quic = *transport == Transport::Quic;
    if let Some(params) = &config.quic_params {
        params.validate(quic)?;
    }
    if (quic && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3))
        || (!quic && config.http_version == XhttpVersion::H3)
    {
        return Err(invalid(
            "XHTTP HTTP version does not match listener transport",
        ));
    }
    Ok(())
}

fn validate_tls(protocol: &ServerProxyConfig, transport: &Transport) -> io::Result<()> {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        return Ok(());
    };
    for target in tls_targets.values().chain(default_tls_target.as_deref()) {
        validate_tls_target(target, transport)?;
    }
    for target in shadowtls_targets.values() {
        validate_shadow(target, transport)?;
    }
    reality_targets
        .values()
        .try_for_each(|target| validate_reality(target, transport))
}

fn validate_tls_target(target: &TlsServerConfig, transport: &Transport) -> io::Result<()> {
    if let ServerProxyConfig::Xhttp(config) = &target.protocol {
        config.tls_alpn(&target.alpn_protocols)?;
    }
    validate_server_transport(&target.protocol, transport)
}

fn validate_shadow(target: &ShadowTlsServerConfig, transport: &Transport) -> io::Result<()> {
    if contains_server(&target.protocol) {
        return Err(invalid("ShadowTLS cannot wrap XHTTP"));
    }
    validate_server_transport(&target.protocol, transport)
}

fn validate_reality(target: &RealityServerConfig, transport: &Transport) -> io::Result<()> {
    if let ServerProxyConfig::Xhttp(config) = &target.protocol
        && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H2)
    {
        return Err(invalid("REALITY XHTTP requires H2"));
    }
    validate_server_transport(&target.protocol, transport)
}
