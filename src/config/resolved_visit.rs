use std::io;

use super::ValidatedConfigs;
use super::resolved::{
    ResolvedClientChain as ClientChain, ResolvedClientConfig as ClientConfig,
    ResolvedClientHop as ClientChainHop, ResolvedClientProxyConfig as ClientProxyConfig,
    ResolvedConfig as Config, ResolvedRuleActionConfig as RuleActionConfig,
    ResolvedRuleConfig as RuleConfig, ResolvedServerProxyConfig as ServerProxyConfig,
    ResolvedShadowTlsServerHandshakeConfig as ShadowTlsServerHandshakeConfig,
};
use super::target_visit::VisitTargets;
use crate::option_util::NoneOrSome;

type Visitor<'a> = dyn FnMut(&mut ClientConfig) -> io::Result<()> + 'a;

pub(crate) fn rules(configs: &[Config]) -> impl Iterator<Item = &RuleConfig> {
    configs.iter().flat_map(|config| {
        let (rules, packet_rules, protocol) = match config {
            Config::Server(server) => (&server.rules, None, Some(&server.protocol)),
            Config::TunServer(tun) => (&tun.rules, Some(&tun.packet_rules), None),
        };
        rules
            .iter()
            .chain(packet_rules.into_iter().flat_map(|rules| rules.iter()))
            .chain(protocol.into_iter().flat_map(protocol_rules))
    })
}

fn protocol_rules(protocol: &ServerProxyConfig) -> impl Iterator<Item = &RuleConfig> {
    protocol_rule_sets(protocol).flat_map(|rules| rules.iter())
}

type RuleTarget<'a> = (&'a NoneOrSome<RuleConfig>, &'a ServerProxyConfig);

fn plain_tls_rules<'a>(
    targets: impl Iterator<Item = &'a super::resolved::ResolvedTlsServerConfig>,
    default: Option<&'a super::resolved::ResolvedTlsServerConfig>,
) -> Vec<RuleTarget<'a>> {
    targets
        .chain(default)
        .map(|target| (&target.override_rules, &target.protocol))
        .collect()
}

fn tls_rules(protocol: &ServerProxyConfig) -> Vec<RuleTarget<'_>> {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        return Vec::new();
    };
    let mut targets = plain_tls_rules(tls_targets.values(), default_tls_target.as_deref());
    for target in shadowtls_targets.values() {
        targets.push((&target.override_rules, &target.protocol));
    }
    for target in reality_targets.values() {
        targets.push((&target.override_rules, &target.protocol));
    }
    targets
}

pub(crate) fn protocol_rule_sets(
    protocol: &ServerProxyConfig,
) -> Box<dyn Iterator<Item = &NoneOrSome<RuleConfig>> + '_> {
    let targets: Vec<_> = match protocol {
        ServerProxyConfig::Websocket { targets } => targets
            .iter()
            .map(|target| (&target.override_rules, &target.protocol))
            .collect(),
        ServerProxyConfig::SudokuMask(config) => return protocol_rule_sets(&config.protocol),
        ServerProxyConfig::Xhttp(config) => return protocol_rule_sets(&config.protocol),
        _ => tls_rules(protocol),
    };
    Box::new(
        targets.into_iter().flat_map(|(rules, protocol)| {
            std::iter::once(rules).chain(protocol_rule_sets(protocol))
        }),
    )
}

pub(crate) fn visit_chain(chain: &mut ClientChain, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for hop in chain.hops.iter_mut() {
        visit_hop(hop, visitor)?;
    }
    Ok(())
}

pub(crate) fn visit_hop(hop: &mut ClientChainHop, visitor: &mut Visitor<'_>) -> io::Result<()> {
    super::plan_ops::visit_leaves(hop, &mut |client| visit_client(client, visitor))
}

pub(crate) fn visit_client(client: &mut ClientConfig, visitor: &mut Visitor<'_>) -> io::Result<()> {
    if let ClientProxyConfig::Wireguard(config) = &mut client.protocol
        && let Some(chain) = &mut config.peer_client_chain
    {
        visit_chain(chain, visitor)?;
    }
    visitor(client)
}

pub(crate) fn client_tree(client: &ClientConfig) -> Box<dyn Iterator<Item = &ClientConfig> + '_> {
    let carrier: Box<dyn Iterator<Item = &ClientConfig>> = match &client.protocol {
        ClientProxyConfig::Wireguard(config) => Box::new(
            config
                .peer_client_chain
                .iter()
                .flat_map(|chain| chain.hops.iter().flat_map(super::composition::clients))
                .flat_map(client_tree),
        ),
        _ => Box::new(std::iter::empty()),
    };
    Box::new(carrier.chain(std::iter::once(client)))
}

fn visit_rules(rules: &mut NoneOrSome<RuleConfig>, visitor: &mut Visitor<'_>) -> io::Result<()> {
    for rule in rules.iter_mut() {
        if let RuleActionConfig::Allow { client_chains, .. } = &mut rule.action {
            for chain in client_chains.iter_mut() {
                visit_chain(chain, visitor)?;
            }
        }
    }
    Ok(())
}

struct Clients<'a, 'b>(&'a mut Visitor<'b>);

impl VisitTargets for Clients<'_, '_> {
    type Protocol = ServerProxyConfig;
    type Rule = RuleConfig;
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
                visit_hop(hop, self.0)?;
            }
        }
        Ok(())
    }

    fn destination(&mut self, chain: &mut NoneOrSome<Self::Hop>) -> io::Result<()> {
        for hop in chain.iter_mut() {
            visit_hop(hop, self.0)?;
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

fn raw_ip(protocol: &ServerProxyConfig) -> bool {
    matches!(protocol, ServerProxyConfig::Wireguard(profile) if profile.traffic == super::wireguard::WireguardTraffic::RawIp)
}

fn visit_flow_config(config: &mut Config, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match config {
        Config::Server(server) => {
            if !raw_ip(&server.protocol) {
                visit_rules(&mut server.rules, visitor)?;
            }
            visit_protocol(&mut server.protocol, visitor)
        }
        Config::TunServer(tun) if tun.stack.uses_flow() => visit_rules(&mut tun.rules, visitor),
        _ => Ok(()),
    }
}

fn visit_packet_config(config: &mut Config, visitor: &mut Visitor<'_>) -> io::Result<()> {
    match config {
        Config::Server(server) if raw_ip(&server.protocol) => {
            visit_rules(&mut server.rules, visitor)
        }
        Config::TunServer(tun) if tun.stack.uses_packets() => {
            let rules = if tun.stack == super::tun::TunStack::Hybrid {
                &mut tun.settings.packet_rules
            } else {
                &mut tun.settings.rules
            };
            visit_rules(rules, visitor)
        }
        _ => Ok(()),
    }
}

impl ValidatedConfigs {
    pub(crate) fn refresh_catalog(&mut self) -> io::Result<()> {
        if let Some(mut catalog) = self.catalog.take() {
            self.visit_clients(&mut |client| {
                catalog.update_client(client);
                Ok(())
            })?;
            self.catalog = Some(catalog);
        }
        Ok(())
    }

    pub(crate) fn visit_clients(&mut self, visitor: &mut Visitor<'_>) -> io::Result<()> {
        for source in &mut self.remote_rules {
            if let Some(download) = &mut source.download {
                visit_chain(&mut download.client_chain, visitor)?;
            }
        }
        for config in &mut self.configs {
            visit_flow_config(config, visitor)?;
        }
        self.visit_endpoint_clients(visitor)?;
        self.visit_dns_clients(visitor)
    }

    fn visit_endpoint_clients(&mut self, visitor: &mut Visitor<'_>) -> io::Result<()> {
        for endpoint in &mut self.wireguard_endpoints {
            if let Some(chain) = &mut endpoint.peer_client_chain {
                visit_chain(chain, visitor)?;
            }
            if let Some(inbound) = &mut endpoint.inbound
                && endpoint.traffic == super::wireguard::WireguardTraffic::TcpUdp
            {
                visit_rules(&mut inbound.rules, visitor)?;
            }
        }
        Ok(())
    }

    fn visit_dns_clients(&mut self, visitor: &mut Visitor<'_>) -> io::Result<()> {
        for group in &mut self.dns_groups {
            for spec in &mut group.specs {
                for chain in &mut spec.client_chains {
                    visit_chain(chain, visitor)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn visit_packet_clients(&mut self, visitor: &mut Visitor<'_>) -> io::Result<()> {
        for config in &mut self.configs {
            visit_packet_config(config, visitor)?;
        }
        for endpoint in &mut self.wireguard_endpoints {
            if endpoint.traffic == super::wireguard::WireguardTraffic::RawIp
                && let Some(inbound) = &mut endpoint.inbound
            {
                visit_rules(&mut inbound.rules, visitor)?;
            }
        }
        Ok(())
    }
}
