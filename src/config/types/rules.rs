//! Rule configuration types.

use serde::{Deserialize, Serialize};

use crate::address::{NetLocation, NetLocationMask};
use crate::config::{AntiDpiProfileRef, AutoProfileConfig};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::rules::Expression;

use super::client::ClientConfig;
use super::selection::ConfigSelection;

mod chain_codec;
mod decode;
mod encode;
#[derive(Debug, Clone)]
pub struct RuleRecord<C, A = AutoProfileConfig> {
    pub criteria: RuleCriteria<A>,
    pub action: RuleActionRecord<C>,
}

pub type RuleConfig = RuleRecord<ClientChain>;

#[derive(Debug, Clone)]
pub struct RuleCriteria<A = AutoProfileConfig> {
    pub description: Option<std::sync::Arc<crate::control::catalog::RuleDescription>>,
    pub expression: Expression,
    pub no_resolve: bool,
    /// Present only on the synthetic final rule of a top-level JSON policy.
    pub(crate) policy_default: Option<blazecore_domain::routing::DomainStrategy>,
    pub anti_dpi: Option<Box<AntiDpiProfileRef>>,
    pub anti_dpi_auto: Option<Box<A>>,
    pub compiled: Option<std::sync::Arc<crate::rules::Predicate>>,
}

impl<A> Default for RuleCriteria<A> {
    fn default() -> Self {
        Self {
            description: None,
            expression: Expression::Legacy(OneOrSome::One(NetLocationMask::ANY)),
            no_resolve: false,
            policy_default: None,
            anti_dpi: None,
            anti_dpi_auto: None,
            compiled: None,
        }
    }
}

impl<A> RuleCriteria<A> {
    pub(in crate::config) fn with_auto_profile<B>(
        self,
        anti_dpi_auto: Option<Box<B>>,
    ) -> RuleCriteria<B> {
        RuleCriteria {
            description: self.description,
            expression: self.expression,
            no_resolve: self.no_resolve,
            policy_default: self.policy_default,
            anti_dpi: self.anti_dpi,
            anti_dpi_auto,
            compiled: self.compiled,
        }
    }
}

impl<C, A> RuleRecord<C, A> {
    pub(crate) fn compile(&mut self, compiler: &mut crate::rules::Compiler) -> std::io::Result<()> {
        self.check_profiles()?;
        if self.criteria.compiled.is_some() {
            return Ok(());
        }
        let expression = std::mem::replace(
            &mut self.criteria.expression,
            Expression::Legacy(OneOrSome::Some(Vec::new())),
        );
        let predicate = match expression {
            Expression::Legacy(masks) => compiler.legacy(masks.into_vec())?,
            expression => compiler.compile(expression)?,
        };
        self.warn_unresolved(&predicate);
        self.criteria.compiled = Some(predicate);
        Ok(())
    }
    fn check_profiles(&self) -> std::io::Result<()> {
        if self.criteria.anti_dpi.is_some() && matches!(self.action, RuleActionRecord::Block) {
            return Err(crate::config::composition::invalid(
                "anti_dpi requires an allow rule",
            ));
        }
        if self.criteria.anti_dpi_auto.is_some() && matches!(self.action, RuleActionRecord::Block) {
            return Err(crate::config::composition::invalid(
                "anti_dpi_auto requires an allow rule",
            ));
        }
        Ok(())
    }
    fn warn_unresolved(&self, predicate: &crate::rules::Predicate) {
        if matches!(self.action, RuleActionRecord::Block)
            && predicate.dependencies.ip
            && (self.criteria.no_resolve || predicate.has_no_resolve_ip())
        {
            log::warn!(
                "block rule with no_resolve IP predicates can fall through when no address is available (including under not)"
            );
        }
    }
}
impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            criteria: RuleCriteria::default(),
            action: RuleActionConfig::Allow {
                override_address: None,
                client_chains: NoneOrSome::One(ClientChain::default()),
            },
        }
    }
}

/// A complete proxy chain - a sequence of hops that traffic traverses.
///
/// Can be deserialized from:
/// - An array of hops: `[hop1, hop2, ...]`
/// - An object with `chain` key: `{ chain: [hop1, hop2, ...] }`
/// - A single hop (string or inline config): `"group-name"` or `{ address: ..., protocol: ... }`
#[derive(Debug, Clone)]
pub struct ClientChain {
    /// The hops in this chain, from first (closest to client) to last (closest to target).
    pub hops: OneOrSome<ClientChainHop>,
}

impl Default for ClientChain {
    fn default() -> Self {
        Self {
            hops: OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(
                ClientConfig::default(),
            ))),
        }
    }
}

/// A step in a proxy chain, possibly expanded into a complete group member path.
///
/// Each hop represents one step in the chain. A hop can be:
/// - An inline proxy or a group reference retaining the group's selection policy
/// - A round-robin pool of immediate alternatives (inline proxies or groups)
#[derive(Debug, Clone)]
pub enum ClientChainHop {
    /// Inline proxy or group reference, preserving the group's policy and member paths.
    Single(ConfigSelection<ClientConfig>),

    /// Round-robin pool of inline proxies and group references.
    /// Each listed alternative gets one turn; nested groups retain their own policy.
    Pool(OneOrSome<ConfigSelection<ClientConfig>>),
}

impl ClientChainHop {
    pub(crate) fn selections(&self) -> &[ConfigSelection<ClientConfig>] {
        match self {
            Self::Single(member) | Self::Pool(OneOrSome::One(member)) => {
                std::slice::from_ref(member)
            }
            Self::Pool(OneOrSome::Some(members)) => members.as_slice(),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum RuleActionRecord<C> {
    Allow {
        override_address: Option<NetLocation>,

        /// Multiple proxy chains for round-robin selection.
        /// Each chain is a sequence of hops.
        /// Field name: `client_chains` (alias: `client_chain` for backward compatibility)
        ///
        /// - `NoneOrSome::Unspecified` → Default to single chain with direct hop
        /// - `NoneOrSome::None` → Error (validated later)
        /// - `NoneOrSome::One(chain)` → Single chain
        /// - `NoneOrSome::Some(chains)` → Multiple chains for round-robin
        client_chains: NoneOrSome<C>,
    },
    Block,
}

pub type RuleActionConfig = RuleActionRecord<ClientChain>;

#[cfg(test)]
mod tests;
