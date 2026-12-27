use std::io;

use super::target_visit::VisitTargets;
use super::{Config, ConfigSelection, RuleConfig, ServerProxyConfig};
use crate::option_util::NoneOrSome;
use crate::rules::Compiler;

type RuleVisitor<'a> = dyn FnMut(&mut RuleConfig) -> io::Result<()> + 'a;
type GroupVisitor<'a> = dyn FnMut(&str) -> io::Result<()> + 'a;

fn rules(
    rules: &mut NoneOrSome<ConfigSelection<RuleConfig>>,
    visitor: &mut RuleVisitor<'_>,
    group: &mut GroupVisitor<'_>,
) -> io::Result<()> {
    for rule in rules.iter_mut() {
        match rule {
            ConfigSelection::Config(rule) => visitor(rule)?,
            ConfigSelection::GroupName(name) => group(name)?,
        }
    }
    Ok(())
}

struct Rules<'a, 'b, 'c> {
    visitor: &'a mut RuleVisitor<'b>,
    group: &'a mut GroupVisitor<'c>,
}

impl VisitTargets for Rules<'_, '_, '_> {
    type Protocol = ServerProxyConfig;
    type Rule = ConfigSelection<RuleConfig>;
    type Hop = super::ClientChainHop;
    type Handshake = super::ShadowTlsServerHandshakeConfig;

    fn target(
        &mut self,
        overrides: &mut NoneOrSome<Self::Rule>,
        protocol: &mut ServerProxyConfig,
    ) -> io::Result<()> {
        rules(overrides, self.visitor, self.group)?;
        self.protocol(protocol)
    }

    fn destination(&mut self, _: &mut NoneOrSome<Self::Hop>) -> io::Result<()> {
        Ok(())
    }

    fn handshake(&mut self, _: &mut Self::Handshake) -> io::Result<()> {
        Ok(())
    }
}

impl Rules<'_, '_, '_> {
    fn protocol(&mut self, protocol: &mut ServerProxyConfig) -> io::Result<()> {
        match protocol {
            ServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                ..
            } => self.tls(
                tls_targets,
                default_tls_target.as_deref_mut(),
                shadowtls_targets,
                reality_targets,
            ),
            ServerProxyConfig::Websocket { targets } => self.websocket(targets),
            ServerProxyConfig::SudokuMask(config) => self.protocol(&mut config.protocol),
            ServerProxyConfig::Xhttp(config) => self.protocol(&mut config.protocol),
            _ => Ok(()),
        }
    }
}

fn profiles(configs: &[Config]) -> std::collections::BTreeMap<String, super::AntiDpiProfileConfig> {
    configs
        .iter()
        .find_map(|config| match config {
            Config::GlobalSettings(settings) => Some(settings.anti_dpi_profiles.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

pub(crate) fn compile(configs: &mut [Config], compiler: &mut Compiler) -> io::Result<()> {
    let profiles = profiles(configs);
    visit(
        configs,
        &mut |rule| {
            if let Some(profile) = &mut rule.criteria.anti_dpi {
                profile.bind(&profiles)?;
            }
            if let Some(auto) = &rule.criteria.anti_dpi_auto {
                // Check profile references even in rule groups no listener uses.
                auto.validate_profiles(&profiles)?;
            }
            rule.compile(compiler)
        },
        &mut |_| Ok(()),
    )
}

pub(crate) fn visit(
    configs: &mut [Config],
    visitor: &mut RuleVisitor<'_>,
    group: &mut GroupVisitor<'_>,
) -> io::Result<()> {
    for config in configs {
        match config {
            Config::Server(server) => {
                rules(&mut server.rules, visitor, group)?;
                Rules { visitor, group }.protocol(&mut server.protocol)?;
            }
            Config::TunServer(tun) => {
                rules(&mut tun.rules, visitor, group)?;
                rules(&mut tun.packet_rules, visitor, group)?;
            }
            Config::RuleConfigGroup(group) => {
                for rule in group.rules.iter_mut() {
                    visitor(rule)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    fn assert_defaults(rules: serde_json::Value) {
        let configs = serde_json::from_value(serde_json::json!([{
            "address":"127.0.0.1:1080","protocol":{"type":"socks"},"rules":rules
        }]))
        .unwrap();
        let validated = crate::config::create_server_configs(configs).unwrap();
        let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!("expected server")
        };
        let rule = server.rules.iter().next().unwrap();
        let predicate = rule
            .criteria
            .compiled
            .as_ref()
            .unwrap_or_else(|| panic!("uncompiled validation-generated rule: {rules}"));
        assert_eq!(
            predicate.evaluate(Some("example.com"), None, 443),
            crate::rules::Outcome::Match,
            "rules: {rules}"
        );
    }

    #[test]
    fn generated_defaults_are_compiled_during_validation() {
        for rules in [
            serde_json::json!([]),
            serde_json::json!("block-all"),
            serde_json::json!("allow-all-direct"),
        ] {
            assert_defaults(rules);
        }
    }

    fn shared_listeners() -> Vec<super::Config> {
        let listener = |port: u16| {
            serde_json::json!({
                "address":format!("127.0.0.1:{port}"),
                "protocol":{"type":"socks"},
                "rules":"shared"
            })
        };
        serde_json::from_value(serde_json::json!([
            {
                "rule_group":"shared",
                "rules":[{"masks":{"domain_suffix":["example.com"]},"action":"block"}]
            },
            listener(1080),
            listener(1081)
        ]))
        .unwrap()
    }

    #[test]
    fn group_predicates_are_shared_before_listener_expansion() {
        let configs = shared_listeners();
        let validated = crate::config::create_server_configs(configs).unwrap();
        let predicates: Vec<_> = validated
            .configs
            .iter()
            .filter_map(|config| {
                if let crate::config::ResolvedConfig::Server(server) = config {
                    let rule = server.rules.iter().next().unwrap();
                    Some(rule.criteria.compiled.as_ref().unwrap().clone())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(predicates.len(), 2);
        assert!(Arc::ptr_eq(&predicates[0], &predicates[1]));
    }
}
