use std::io;
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};
use std::sync::Arc;

use blazecore_domain::anti_dpi::{
    DatagramStrategy, OneShotRepeatBudget, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    RepeatDelay, RepeatPayloadLimit, Strategy, TcpProtocol, UdpProfiles, UnmatchedProtocol,
};
use serde::Serialize;

use super::catalog::RuleDescription;
use super::flows::{FlowContext, FlowRegistry};
use crate::anti_dpi::strategy_kind;
use crate::config::client_visit::sorted_targets;
use crate::config::{
    HopPlan, ResolvedConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedServerProxyConfig, ValidatedConfigs,
};
use crate::option_util::{NoneOrSome, OneOrSome};

#[derive(Serialize)]
pub(crate) struct RulesSnapshot<'a> {
    rules: &'a [serde_json::Value],
    #[serde(rename = "blazecoreGeneration")]
    generation: u64,
}

impl<'a> RulesSnapshot<'a> {
    pub(crate) fn new(rules: &'a [serde_json::Value], generation: u64) -> Self {
        Self { rules, generation }
    }
}

#[derive(Serialize)]
struct RuleMetadata<'a> {
    inbound: &'a str,
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    anti_dpi: Option<AntiDpiPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct: Option<DirectPlan>,
}

mod plans;
use plans::{AntiDpiPlan, DirectPlan};

struct Builder {
    registry: Option<Arc<FlowRegistry>>,
    generation: u64,
    rules: Vec<serde_json::Value>,
}

impl Builder {
    fn project_rules(
        &mut self,
        rules: &mut NoneOrSome<ResolvedRuleConfig>,
        inbound: &str,
        scope: &str,
        protocol: &str,
    ) {
        for rule in rules.iter_mut() {
            let mut description = describe(rule);
            if let Some(registry) = &self.registry {
                description.context = Some(Arc::new(FlowContext {
                    registry: registry.clone(),
                    generation: self.generation,
                    inbound: inbound.into(),
                    scope: scope.into(),
                    protocol: protocol.into(),
                }));
            }
            self.push_rule(rule, &description, inbound, scope);
            rule.criteria.description = Some(Arc::new(description));
        }
    }
    fn push_rule(
        &mut self,
        rule: &ResolvedRuleConfig,
        description: &RuleDescription,
        inbound: &str,
        scope: &str,
    ) {
        self.rules.push(serde_json::json!({
            "index": self.rules.len(),
            "type": "BlazeCore",
            "payload": format!("{inbound} ({scope}): {}", description.payload),
            "proxy": description.proxy,
            "size": -1,
            "blazecore": RuleMetadata {
                inbound,
                scope,
                anti_dpi: AntiDpiPlan::for_rule(rule),
                direct: DirectPlan::for_rule(rule),
            },
        }));
    }

    fn project_target(
        &mut self,
        rules: &mut NoneOrSome<ResolvedRuleConfig>,
        protocol: &mut ResolvedServerProxyConfig,
        inherited: &NoneOrSome<ResolvedRuleConfig>,
        inbound: &str,
        scope: &str,
    ) {
        if rules.is_empty() {
            // Project inherited contexts without rebuilding shared routing pools or counters.
            let mut effective = inherited.clone();
            let first = self.rules.len();
            self.project_rules(&mut effective, inbound, scope, inbound_type(protocol));
            for rule in &mut self.rules[first..] {
                rule["blazecore"]["inherited"] = serde_json::json!(true);
            }
            self.project_protocol(protocol, inbound, scope, &effective);
        } else {
            self.project_rules(rules, inbound, scope, inbound_type(protocol));
            self.project_protocol(protocol, inbound, scope, rules);
        }
    }

    fn project_protocol(
        &mut self,
        protocol: &mut ResolvedServerProxyConfig,
        inbound: &str,
        scope: &str,
        inherited: &NoneOrSome<ResolvedRuleConfig>,
    ) {
        let mut visitor = Targets::new(self, inbound, scope, inherited);
        match protocol {
            ResolvedServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                shadowtls_targets,
                reality_targets,
                ..
            } => {
                visitor.tls(tls_targets, default_tls_target.as_deref_mut());
                visitor.shadow(shadowtls_targets);
                visitor.reality(reality_targets);
            }
            ResolvedServerProxyConfig::Websocket { targets } => visitor.websocket(targets),
            _ => visitor.nested(protocol),
        }
    }
}
struct Targets<'a> {
    builder: &'a mut Builder,
    inbound: &'a str,
    scope: &'a str,
    inherited: &'a NoneOrSome<ResolvedRuleConfig>,
}
type TargetMap<T> = std::collections::HashMap<String, T>;
impl<'a> Targets<'a> {
    fn new(
        builder: &'a mut Builder,
        inbound: &'a str,
        scope: &'a str,
        inherited: &'a NoneOrSome<ResolvedRuleConfig>,
    ) -> Self {
        Self {
            builder,
            inbound,
            scope,
            inherited,
        }
    }
    fn websocket(&mut self, targets: &mut OneOrSome<crate::config::ResolvedWebsocketServerConfig>) {
        for (index, target) in targets.iter_mut().enumerate() {
            self.visit(
                &mut target.override_rules,
                &mut target.protocol,
                format!("websocket/{index}"),
            );
        }
    }
}
impl Targets<'_> {
    fn visit(
        &mut self,
        rules: &mut NoneOrSome<ResolvedRuleConfig>,
        protocol: &mut ResolvedServerProxyConfig,
        label: String,
    ) {
        let path = format!("{}/{label}", self.scope);
        self.builder
            .project_target(rules, protocol, self.inherited, self.inbound, &path);
    }
    fn tls(
        &mut self,
        targets: &mut TargetMap<crate::config::ResolvedTlsServerConfig>,
        default: Option<&mut crate::config::ResolvedTlsServerConfig>,
    ) {
        for (key, target) in sorted_targets(targets) {
            self.visit(
                &mut target.override_rules,
                &mut target.protocol,
                format!("tls/{key}"),
            );
        }
        if let Some(target) = default {
            self.visit(
                &mut target.override_rules,
                &mut target.protocol,
                "tls/default".into(),
            );
        }
    }
    fn shadow(&mut self, targets: &mut TargetMap<crate::config::ResolvedShadowTlsServerConfig>) {
        for (key, target) in sorted_targets(targets) {
            self.visit(
                &mut target.override_rules,
                &mut target.protocol,
                format!("shadowtls/{key}"),
            );
        }
    }
    fn reality(&mut self, targets: &mut TargetMap<crate::config::ResolvedRealityServerConfig>) {
        for (key, target) in sorted_targets(targets) {
            self.visit(
                &mut target.override_rules,
                &mut target.protocol,
                format!("reality/{key}"),
            );
        }
    }
    fn nested(&mut self, protocol: &mut ResolvedServerProxyConfig) {
        match protocol {
            ResolvedServerProxyConfig::SudokuMask(config) => self.builder.project_protocol(
                &mut config.protocol,
                self.inbound,
                &format!("{}/sudoku_mask", self.scope),
                self.inherited,
            ),
            ResolvedServerProxyConfig::Xhttp(config) => {
                self.visit(&mut NoneOrSome::None, &mut config.protocol, "xhttp".into())
            }
            _ => {}
        }
    }
}
fn describe(rule: &ResolvedRuleConfig) -> RuleDescription {
    rule.criteria
        .description
        .as_deref()
        .cloned()
        .unwrap_or_else(|| RuleDescription {
            payload: "match all".into(),
            proxy: if matches!(rule.action, crate::config::ResolvedRuleActionConfig::Block) {
                "REJECT"
            } else {
                "DIRECT"
            }
            .into(),
            context: None,
        })
}

pub fn inbound_type(protocol: &ResolvedServerProxyConfig) -> &'static str {
    match protocol {
        ResolvedServerProxyConfig::Socks { .. } => "Socks5",
        ResolvedServerProxyConfig::Http { .. } => "HTTP",
        ResolvedServerProxyConfig::Vless { .. } => "VLESS",
        ResolvedServerProxyConfig::Vmess { .. } => "Vmess",
        ResolvedServerProxyConfig::Shadowsocks { .. } => "Shadowsocks",
        ResolvedServerProxyConfig::Snell { .. } => "Snell",
        ResolvedServerProxyConfig::Trojan { .. } => "Trojan",
        ResolvedServerProxyConfig::Anytls { .. } => "AnyTLS",
        ResolvedServerProxyConfig::Wireguard(config) => tunnel_name(config.amnezia.is_some()),
        _ => transport_type(protocol),
    }
}
fn transport_type(protocol: &ResolvedServerProxyConfig) -> &'static str {
    match protocol {
        ResolvedServerProxyConfig::Tls { .. } => "TLS",
        ResolvedServerProxyConfig::Websocket { .. } => "WebSocket",
        ResolvedServerProxyConfig::SudokuMask(config) => inbound_type(&config.protocol),
        ResolvedServerProxyConfig::Xhttp(_) => "XHTTP",
        ResolvedServerProxyConfig::HttpRouter(_) => "HTTP router",
        _ => "BlazeCore",
    }
}

fn tunnel_name(amnezia: bool) -> &'static str {
    if amnezia { "AmneziaWG" } else { "WireGuard" }
}

pub fn attach(
    validated: &mut ValidatedConfigs,
    generation: u64,
    registry: Option<Arc<FlowRegistry>>,
) -> io::Result<Vec<serde_json::Value>> {
    let mut builder = Builder {
        registry,
        generation,
        rules: Vec::new(),
    };
    for (index, config) in validated.configs.iter_mut().enumerate() {
        project_inbound(&mut builder, index, config);
    }
    for endpoint in &mut validated.wireguard_endpoints {
        if let Some(inbound) = &mut endpoint.inbound {
            builder.project_rules(
                &mut inbound.rules,
                inbound.name.as_deref().unwrap_or(&endpoint.id),
                "wireguard",
                tunnel_name(endpoint.amnezia.is_some()),
            );
        }
    }
    check_size(&builder.rules, generation)?;
    Ok(builder.rules)
}
fn check_size(rules: &[serde_json::Value], generation: u64) -> io::Result<()> {
    if serde_json::to_vec(&RulesSnapshot::new(rules, generation))
        .map_err(io::Error::other)?
        .len()
        > 32 * 1024 * 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rule catalog exceeds 32 MiB",
        ));
    }
    Ok(())
}
fn project_inbound(builder: &mut Builder, index: usize, config: &mut ResolvedConfig) {
    match config {
        ResolvedConfig::Server(server) => {
            let inbound = server
                .name
                .clone()
                .unwrap_or_else(|| format!("inbound-{index}"));
            builder.project_rules(
                &mut server.rules,
                &inbound,
                "root",
                inbound_type(&server.protocol),
            );
            builder.project_protocol(&mut server.protocol, &inbound, "root", &server.rules);
        }
        ResolvedConfig::TunServer(tun) => {
            let inbound = tun.name.clone().unwrap_or_else(|| format!("tun-{index}"));
            builder.project_rules(&mut tun.rules, &inbound, "root", "Tun");
        }
    }
}

#[cfg(test)]
mod tests;
