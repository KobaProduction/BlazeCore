use super::{PemUsage, PemVisitor, visit_optional_pem};
use crate::config::types::xhttp::XhttpClientConfig;
use crate::config::{
    ClientChain, ClientChainHop, ClientConfig, ClientConfigGroup, ClientProxyConfig, Config,
    ConfigSelection, DnsConfig, DnsServerSpec, RealityServerConfig, RuleActionConfig, RuleConfig,
    ServerConfig, ServerProxyConfig, ShadowTlsServerConfig, ShadowTlsServerHandshakeConfig,
    TlsServerConfig, TunConfig,
};
use std::collections::HashMap;
use std::io;

pub(super) fn visit_config_pems(
    config: &mut Config,
    visitor: &mut PemVisitor<'_>,
) -> io::Result<()> {
    visit_downloads(config, visitor)?;
    match config {
        Config::GlobalSettings(settings) => visit_dns(&mut settings.default_dns, visitor),
        Config::Server(server) => visit_server(server, visitor)?,
        Config::ClientConfigGroup(group) => visit_group(group, visitor),
        Config::TunServer(tun) => visit_tun(tun, visitor),
        Config::DnsConfigGroup(group) => visit_specs(&mut group.dns_servers, visitor),
        Config::RuleConfigGroup(group) => {
            for rule in group.rules.iter_mut() {
                visit_action(&mut rule.action, visitor);
            }
        }
        _ => {}
    }
    Ok(())
}

fn visit_downloads(config: &mut Config, visitor: &mut PemVisitor<'_>) -> io::Result<()> {
    crate::rule_set::visit_sources(std::slice::from_mut(config), &mut |source| {
        if let Some(download) = &mut source.download {
            visit_chain(&mut download.client_chain, visitor);
        }
        Ok(())
    })
}

fn visit_tun(tun: &mut TunConfig, visitor: &mut PemVisitor<'_>) {
    for rule in tun.rules.iter_mut().chain(tun.packet_rules.iter_mut()) {
        visit_rule(rule, visitor);
    }
    visit_dns(&mut tun.dns, visitor);
}

fn visit_dns(dns: &mut Option<DnsConfig>, visitor: &mut PemVisitor<'_>) {
    if let Some(dns) = dns {
        visit_specs(&mut dns.servers, visitor);
    }
}

fn visit_server(
    server_config: &mut ServerConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    // Check QUIC settings
    if let Some(ref mut quic_settings) = server_config.quic_settings {
        visitor(&mut quic_settings.cert, PemUsage::ServerIdentity);
        visitor(&mut quic_settings.key, PemUsage::ServerIdentity);
        for cert in quic_settings.client_ca_certs.iter_mut() {
            visitor(cert, PemUsage::Reload);
        }
    }

    // Recursively check the protocol
    visit_server_proxy(&mut server_config.protocol, visitor)?;

    // Check rules
    for rule in server_config.rules.iter_mut() {
        visit_rule(rule, visitor);
    }
    visit_dns(&mut server_config.dns, visitor);
    Ok(())
}

fn visit_specs(
    specs: &mut crate::option_util::NoneOrSome<DnsServerSpec>,
    visitor: &mut PemVisitor<'_>,
) {
    for spec in specs.iter_mut() {
        if let DnsServerSpec::WithOptions { client_chain, .. } = spec {
            for chain in client_chain.iter_mut() {
                visit_chain(chain, visitor);
            }
        }
    }
}

pub(super) fn visit_group(
    client_group_config: &mut ClientConfigGroup,
    visitor: &mut PemVisitor<'_>,
) {
    for selection in client_group_config.client_chains.iter_mut() {
        match selection {
            crate::config::ClientGroupMember::Client(ConfigSelection::Config(client)) => {
                visit_client_config(client, visitor)
            }
            crate::config::ClientGroupMember::Chain { chain, .. } => {
                visit_chain(chain, visitor);
            }
            _ => {}
        }
        // GroupName selections are resolved later, skip here
    }
}

/// Validates that Vision is only enabled when the inner protocol is VLESS.
///
/// Vision (XTLS-RPRX-Vision) is a TLS-in-TLS optimization protocol that requires
/// VLESS as the inner protocol to function correctly.
fn validate_vision_protocol(
    vision_enabled: bool,
    protocol: &ServerProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ServerProxyConfig::Vless { .. } => Ok(()),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type, other_protocol
            ),
        )),
    }
}

fn visit_server_proxy(
    server_proxy: &mut ServerProxyConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    match server_proxy {
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => visit_tls(
            tls_targets,
            default_tls_target.as_deref_mut(),
            shadowtls_targets,
            reality_targets,
            visitor,
        ),
        _ => visit_transport(server_proxy, visitor),
    }
}

fn visit_transport(
    server_proxy: &mut ServerProxyConfig,
    visitor: &mut PemVisitor<'_>,
) -> io::Result<()> {
    match server_proxy {
        ServerProxyConfig::Websocket { targets } => {
            for target in targets.iter_mut() {
                visit_target(&mut target.protocol, &mut target.override_rules, visitor)?;
            }
        }
        ServerProxyConfig::Wireguard(config) => {
            if let Some(chain) = &mut config.peer_client_chain {
                visit_chain(chain, visitor);
            }
        }
        ServerProxyConfig::SudokuMask(config) => {
            visit_server_proxy(&mut config.protocol, visitor)?;
        }
        ServerProxyConfig::Xhttp(config) => {
            visit_server_proxy(&mut config.protocol, visitor)?;
        }
        _ => {}
    }
    Ok(())
}

fn visit_tls(
    tls_targets: &mut HashMap<String, TlsServerConfig>,
    default_tls_target: Option<&mut TlsServerConfig>,
    shadowtls_targets: &mut HashMap<String, ShadowTlsServerConfig>,
    reality_targets: &mut HashMap<String, RealityServerConfig>,
    visitor: &mut PemVisitor<'_>,
) -> io::Result<()> {
    for (sni, tls_config) in tls_targets.iter_mut() {
        visit_tls_target(tls_config, &format!("TLS target '{}'", sni), visitor)?;
    }
    if let Some(tls_config) = default_tls_target {
        visit_tls_target(tls_config, "default TLS target", visitor)?;
    }
    for shadowtls_config in shadowtls_targets.values_mut() {
        visit_shadowtls_target(shadowtls_config, visitor)?;
    }
    for (sni, target) in reality_targets {
        visit_reality(sni, target, visitor)?;
    }
    Ok(())
}

fn visit_reality(
    sni: &str,
    reality_config: &mut RealityServerConfig,
    visitor: &mut PemVisitor<'_>,
) -> io::Result<()> {
    for hop in reality_config.dest_client_chain.iter_mut() {
        visit_hop(hop, visitor);
    }
    // Validate Vision configuration
    validate_vision_protocol(
        reality_config.vision,
        &reality_config.protocol,
        &format!("Reality target '{}'", sni),
    )?;
    visit_target(
        &mut reality_config.protocol,
        &mut reality_config.override_rules,
        visitor,
    )
}

fn visit_target(
    protocol: &mut ServerProxyConfig,
    rules: &mut crate::option_util::NoneOrSome<ConfigSelection<RuleConfig>>,
    visitor: &mut PemVisitor<'_>,
) -> io::Result<()> {
    visit_server_proxy(protocol, visitor)?;
    for rule in rules.iter_mut() {
        visit_rule(rule, visitor);
    }
    Ok(())
}

fn visit_shadowtls_target(
    shadowtls_config: &mut ShadowTlsServerConfig,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    if let ShadowTlsServerHandshakeConfig::Local(ref mut handshake) = shadowtls_config.handshake {
        visitor(&mut handshake.cert, PemUsage::Reload);
        visitor(&mut handshake.key, PemUsage::Reload);
        for cert in handshake.client_ca_certs.iter_mut() {
            visitor(cert, PemUsage::Reload);
        }
    } else if let ShadowTlsServerHandshakeConfig::Remote(handshake) =
        &mut shadowtls_config.handshake
    {
        for hop in handshake.client_chain.iter_mut() {
            visit_hop(hop, visitor);
        }
    }
    visit_target(
        &mut shadowtls_config.protocol,
        &mut shadowtls_config.override_rules,
        visitor,
    )
}

fn visit_tls_target(
    target: &mut TlsServerConfig,
    label: &str,
    visitor: &mut PemVisitor<'_>,
) -> std::io::Result<()> {
    visitor(&mut target.cert, PemUsage::ServerIdentity);
    visitor(&mut target.key, PemUsage::ServerIdentity);
    for cert in target.client_ca_certs.iter_mut() {
        visitor(cert, PemUsage::Reload);
    }
    validate_vision_protocol(target.vision, &target.protocol, label)?;
    visit_target(&mut target.protocol, &mut target.override_rules, visitor)
}

fn visit_rule(rule_selection: &mut ConfigSelection<RuleConfig>, visitor: &mut PemVisitor<'_>) {
    if let ConfigSelection::Config(rule) = rule_selection {
        visit_action(&mut rule.action, visitor);
    }
}

fn visit_action(action: &mut RuleActionConfig, visitor: &mut PemVisitor<'_>) {
    if let RuleActionConfig::Allow { client_chains, .. } = action {
        for chain in client_chains.iter_mut() {
            visit_chain(chain, visitor);
        }
    }
}

fn visit_chain(chain: &mut ClientChain, visitor: &mut PemVisitor<'_>) {
    for hop in chain.hops.iter_mut() {
        visit_hop(hop, visitor);
    }
}

fn visit_hop(hop: &mut ClientChainHop, visitor: &mut PemVisitor<'_>) {
    match hop {
        ClientChainHop::Single(selection) => {
            if let ConfigSelection::Config(client_config) = selection {
                visit_client_config(client_config, visitor);
            }
            // GroupName selections are resolved later, skip here
        }
        ClientChainHop::Pool(selections) => {
            for selection in selections.iter_mut() {
                if let ConfigSelection::Config(client_config) = selection {
                    visit_client_config(client_config, visitor);
                }
                // GroupName selections are resolved later, skip here
            }
        }
    }
}

fn visit_client_config(client_config: &mut ClientConfig, visitor: &mut PemVisitor<'_>) {
    // Check QUIC settings
    if let Some(ref mut quic_config) = client_config.quic_settings {
        visit_optional_pem(&mut quic_config.cert, visitor);
        visit_optional_pem(&mut quic_config.key, visitor);
    }

    // Recurse into client proxy config
    visit_client_proxy(&mut client_config.protocol, visitor);
}

fn visit_client_proxy(client_proxy: &mut ClientProxyConfig, visitor: &mut PemVisitor<'_>) {
    match client_proxy {
        ClientProxyConfig::Wireguard(config) => {
            if let Some(chain) = &mut config.peer_client_chain {
                visit_chain(chain, visitor);
            }
        }
        ClientProxyConfig::Tls(tls) => {
            visit_optional_pem(&mut tls.cert, visitor);
            visit_optional_pem(&mut tls.key, visitor);
            visit_client_proxy(&mut tls.protocol, visitor);
        }
        ClientProxyConfig::Reality { protocol, .. }
        | ClientProxyConfig::ShadowTls { protocol, .. } => visit_client_proxy(protocol, visitor),
        ClientProxyConfig::Websocket(ws) => visit_client_proxy(&mut ws.protocol, visitor),
        ClientProxyConfig::SudokuMask(mask) => visit_client_proxy(&mut mask.protocol, visitor),
        ClientProxyConfig::Xhttp(config) => visit_xhttp(config, visitor),
        _ => {}
    }
}

fn visit_xhttp(config: &mut XhttpClientConfig, visitor: &mut PemVisitor<'_>) {
    if let Some(download) = &mut config.download_settings {
        if let Some(quic) = &mut download.quic_settings {
            visit_optional_pem(&mut quic.cert, visitor);
            visit_optional_pem(&mut quic.key, visitor);
        }
        if let Some(security) = &mut download.security {
            visit_client_proxy(security, visitor);
        }
    }
    visit_client_proxy(&mut config.protocol, visitor);
}
