use super::*;
use crate::config::{
    ResolvedServerProxyConfig, TlsServerConfig, resolved::ResolvedTlsServerConfig,
};
pub(super) struct Target<'a> {
    pub binding: &'a mut Option<Arc<Source>>,
    pub name: Option<&'a str>,
    pub cert: &'a str,
    pub key: &'a str,
    pub sni: Option<&'a str>,
}
type Visitor<'a> = dyn FnMut(Target<'_>) -> io::Result<()> + 'a;
pub(super) fn visit(configs: &mut [Config], visitor: &mut Visitor<'_>) -> io::Result<()> {
    for config in configs {
        if let Config::Server(server) = config {
            if let Some(quic) = &mut server.quic_settings {
                visitor(Target {
                    binding: &mut quic.certificate_binding,
                    name: quic.certificate_source.as_deref(),
                    cert: &quic.cert,
                    key: &quic.key,
                    sni: None,
                })?;
            }
            visit_proxy(&mut server.protocol, visitor)?;
        }
    }
    Ok(())
}
pub(super) fn visit_resolved(
    configs: &mut [crate::config::ResolvedConfig],
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for config in configs {
        if let crate::config::ResolvedConfig::Server(server) = config {
            if let Some(quic) = &mut server.quic_settings {
                visitor(Target {
                    binding: &mut quic.certificate_binding,
                    name: quic.certificate_source.as_deref(),
                    cert: &quic.cert,
                    key: &quic.key,
                    sni: None,
                })?;
            }
            visit_resolved_proxy(&mut server.protocol, visitor)?;
        }
    }
    Ok(())
}
fn visit_proxy(protocol: &mut ServerProxyConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match protocol {
        ServerProxyConfig::Tls { .. } => visit_tls(protocol, visitor)?,
        ServerProxyConfig::Websocket { targets } => {
            for target in targets.iter_mut() {
                visit_proxy(&mut target.protocol, visitor)?;
            }
        }
        ServerProxyConfig::SudokuMask(target) => visit_proxy(&mut target.protocol, visitor)?,
        ServerProxyConfig::Xhttp(target) => visit_proxy(&mut target.protocol, visitor)?,
        _ => {}
    }
    Ok(())
}
fn visit_tls(protocol: &mut ServerProxyConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        unreachable!()
    };
    visit_targets(tls_targets, default_tls_target.as_deref_mut(), visitor)?;
    for target in shadowtls_targets.values_mut() {
        visit_proxy(&mut target.protocol, visitor)?;
    }
    for target in reality_targets.values_mut() {
        visit_proxy(&mut target.protocol, visitor)?;
    }
    Ok(())
}
fn visit_targets(
    tls_targets: &mut HashMap<String, TlsServerConfig>,
    default_tls_target: Option<&mut TlsServerConfig>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for (sni, target) in tls_targets {
        visit_target(target, Some(sni), visitor)?;
    }
    if let Some(target) = default_tls_target {
        visit_target(target, None, visitor)?;
    }
    Ok(())
}
fn visit_target(
    target: &mut TlsServerConfig,
    sni: Option<&str>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    visitor(Target {
        binding: &mut target.certificate_binding,
        name: target.certificate_source.as_deref(),
        cert: &target.cert,
        key: &target.key,
        sni,
    })?;
    visit_proxy(&mut target.protocol, visitor)
}
fn visit_resolved_proxy(
    protocol: &mut ResolvedServerProxyConfig,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    match protocol {
        ResolvedServerProxyConfig::Tls { .. } => visit_resolved_tls(protocol, visitor)?,
        ResolvedServerProxyConfig::Websocket { targets } => {
            for target in targets.iter_mut() {
                visit_resolved_proxy(&mut target.protocol, visitor)?;
            }
        }
        ResolvedServerProxyConfig::SudokuMask(target) => {
            visit_resolved_proxy(&mut target.protocol, visitor)?
        }
        ResolvedServerProxyConfig::Xhttp(target) => {
            visit_resolved_proxy(&mut target.protocol, visitor)?
        }
        _ => {}
    }
    Ok(())
}
fn visit_resolved_tls(
    protocol: &mut ResolvedServerProxyConfig,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    let ResolvedServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        unreachable!()
    };
    visit_resolved_targets(tls_targets, default_tls_target.as_deref_mut(), visitor)?;
    for target in shadowtls_targets.values_mut() {
        visit_resolved_proxy(&mut target.protocol, visitor)?;
    }
    for target in reality_targets.values_mut() {
        visit_resolved_proxy(&mut target.protocol, visitor)?;
    }
    Ok(())
}
fn visit_resolved_targets(
    tls_targets: &mut HashMap<String, ResolvedTlsServerConfig>,
    default_tls_target: Option<&mut ResolvedTlsServerConfig>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for (sni, target) in tls_targets {
        visit_resolved_target(target, Some(sni), visitor)?;
    }
    if let Some(target) = default_tls_target {
        visit_resolved_target(target, None, visitor)?;
    }
    Ok(())
}
fn visit_resolved_target(
    target: &mut ResolvedTlsServerConfig,
    sni: Option<&str>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    visitor(Target {
        binding: &mut target.certificate_binding,
        name: target.certificate_source.as_deref(),
        cert: &target.cert,
        key: &target.key,
        sni,
    })?;
    visit_resolved_proxy(&mut target.protocol, visitor)
}
