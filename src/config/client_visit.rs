use std::io;

use super::{
    ClientChain, ClientChainHop, ClientConfig, ClientProxyConfig, Config, ConfigSelection,
    RuleActionConfig, RuleConfig, ServerProxyConfig, ShadowTlsServerHandshakeConfig,
};
use crate::option_util::NoneOrSome;

type Visitor<'a> = dyn FnMut(&mut ClientConfig) -> io::Result<()> + 'a;

pub(crate) use super::target_visit::sorted_targets;

fn visit_chain(chain: &mut ClientChain, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for hop in chain.hops.iter_mut() {
        visit_source_hop(hop, visitor)?;
    }
    Ok(())
}

fn visit_source_hop(hop: &mut ClientChainHop, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match hop {
        ClientChainHop::Single(selection) => visit_selection(selection, visitor),
        ClientChainHop::Pool(selections) => {
            for selection in selections.iter_mut() {
                visit_selection(selection, visitor)?;
            }
            Ok(())
        }
    }
}

fn visit_selection(
    selection: &mut ConfigSelection<ClientConfig>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    if let ConfigSelection::Config(client) = selection {
        visit_source_client(client, visitor)?;
    }
    Ok(())
}

pub(crate) fn visit_source_client(
    client: &mut ClientConfig,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    if let ClientProxyConfig::Wireguard(config) = &mut client.protocol
        && let Some(chain) = &mut config.peer_client_chain
    {
        visit_chain(chain, visitor)?;
    }
    visitor(client)
}

fn visit_action(action: &mut RuleActionConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    if let RuleActionConfig::Allow { client_chains, .. } = action {
        for chain in client_chains.iter_mut() {
            visit_chain(chain, visitor)?;
        }
    }
    Ok(())
}

fn visit_rules(
    rules: &mut NoneOrSome<ConfigSelection<RuleConfig>>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for rule in rules.iter_mut() {
        if let ConfigSelection::Config(rule) = rule {
            visit_action(&mut rule.action, visitor)?;
        }
    }
    Ok(())
}

fn visit_dns(
    specs: &mut NoneOrSome<super::DnsServerSpec>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for spec in specs.iter_mut() {
        if let super::DnsServerSpec::WithOptions { client_chain, .. } = spec {
            for chain in client_chain.iter_mut() {
                visit_chain(chain, visitor)?;
            }
        }
    }
    Ok(())
}

use super::target_visit::VisitTargets;
fn visit_members(
    group: &mut super::ClientConfigGroup,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for member in group.client_chains.iter_mut() {
        match member {
            super::ClientGroupMember::Client(client) => visit_selection(client, visitor)?,
            super::ClientGroupMember::Chain { chain, .. } => visit_chain(chain, visitor)?,
        }
    }
    Ok(())
}

fn visit_dns_options(
    dns: &mut Option<super::DnsConfig>,
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    if let Some(dns) = dns {
        visit_dns(&mut dns.servers, visitor)?;
    }
    Ok(())
}

fn visit_config(config: &mut Config, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match config {
        Config::GlobalSettings(settings) => visit_dns_options(&mut settings.default_dns, visitor),
        Config::ClientConfigGroup(group) => visit_members(group, visitor),
        Config::RuleConfigGroup(group) => group
            .rules
            .iter_mut()
            .try_for_each(|rule| visit_action(&mut rule.action, visitor)),
        Config::Server(server) => {
            visit_rules(&mut server.rules, visitor)?;
            visit_protocol(&mut server.protocol, visitor)?;
            visit_dns_options(&mut server.dns, visitor)
        }
        Config::TunServer(tun) => {
            visit_rules(&mut tun.rules, visitor)?;
            visit_rules(&mut tun.packet_rules, visitor)?;
            visit_dns_options(&mut tun.dns, visitor)
        }
        Config::DnsConfigGroup(group) => visit_dns(&mut group.dns_servers, visitor),
        _ => Ok(()),
    }
}

pub(crate) fn visit_source_configs(
    configs: &mut [Config],
    visitor: &mut Visitor<'_>,
) -> io::Result<()> {
    for config in configs.iter_mut() {
        visit_config(config, visitor)?;
    }
    crate::rule_set::visit_sources(configs, &mut |rule_source| {
        if let Some(download) = &mut rule_source.download {
            visit_chain(&mut download.client_chain, visitor)?;
        }
        Ok(())
    })
}

struct Clients<'a, 'b>(&'a mut Visitor<'b>);

impl VisitTargets for Clients<'_, '_> {
    type Protocol = ServerProxyConfig;
    type Rule = ConfigSelection<RuleConfig>;
    type Hop = ClientChainHop;
    type Handshake = ShadowTlsServerHandshakeConfig;

    fn target(
        &mut self,
        rules: &mut NoneOrSome<Self::Rule>,
        protocol: &mut ServerProxyConfig,
    ) -> io::Result<()> {
        visit_rules(rules, self.0)?;
        visit_protocol(protocol, self.0)
    }

    fn handshake(&mut self, handshake: &mut Self::Handshake) -> io::Result<()> {
        if let ShadowTlsServerHandshakeConfig::Remote(remote) = handshake {
            for hop in remote.client_chain.iter_mut() {
                visit_source_hop(hop, self.0)?;
            }
        }
        Ok(())
    }

    fn destination(&mut self, chain: &mut NoneOrSome<Self::Hop>) -> io::Result<()> {
        for hop in chain.iter_mut() {
            visit_source_hop(hop, self.0)?;
        }
        Ok(())
    }
}

fn visit_protocol(protocol: &mut ServerProxyConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match protocol {
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => Clients(visitor).tls(
            tls_targets,
            default_tls_target.as_deref_mut(),
            shadowtls_targets,
            reality_targets,
        ),
        ServerProxyConfig::Websocket { targets } => Clients(visitor).websocket(targets),
        _ => visit_transport(protocol, visitor),
    }
}

fn visit_transport(protocol: &mut ServerProxyConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match protocol {
        ServerProxyConfig::Wireguard(config) => {
            if let Some(chain) = &mut config.peer_client_chain {
                visit_chain(chain, visitor)?;
            }
            Ok(())
        }
        ServerProxyConfig::SudokuMask(config) => visit_protocol(&mut config.protocol, visitor),
        ServerProxyConfig::Xhttp(config) => visit_protocol(&mut config.protocol, visitor),
        _ => Ok(()),
    }
}
