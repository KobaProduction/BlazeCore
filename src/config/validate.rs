//! Configuration validation - validates configs and creates final ServerConfigs.

use crate::address::NetLocation;
use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blazecore_domain::source_plan::{NodeBudget, PlanError};

use crate::dns::ParsedDnsUrl;
use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};
use crate::reality::{decode_private_key, decode_short_id};
use crate::thread_util::WorkerCount;
use crate::uuid_util::parse_uuid;
use crate::xhttp::browser::Dialer;

use super::compiler;
use super::plan_ops;
use super::resolved::*;

use super::pem::{NamedPems, embed_optional_pem_from_map, embed_pem_from_map, unprepared_pem_path};
use super::types::server::{AnyTlsUserConfig, NaiveUserConfig};
use super::types::{
    BindLocation, ClientChain, ClientConfig, ClientProxyConfig, Config, ConfigSelection,
    DEFAULT_REALITY_SHORT_ID, DnsConfig, DnsConfigGroup, DnsServerSpec, ExpandedDnsGroup,
    ExpandedDnsSpec, GlobalLimits, PemSource, RuleActionConfig, RuleConfig, ServerConfig,
    ServerProxyConfig, ServerQuicConfig, ShadowTlsServerHandshakeConfig, ShadowsocksConfig,
    TlsServerConfig, Transport, TunConfig, direct_allow_rule,
};

mod diagnostics;

const MIN_TLS_BUFFER_SIZE: usize = 16 * 1024;

/// Result of config validation containing server configs and expanded DNS groups.
/// DNS resolvers are built at runtime from the expanded groups.
pub struct ValidatedConfigs {
    pub catalog: Option<crate::control::catalog::Catalog>,
    pub control: super::ControlConfig,
    pub certificates: Vec<std::sync::Arc<crate::certificates::Source>>,
    pub reload_files: Vec<std::path::PathBuf>,
    pub global_limits: GlobalLimits,
    pub ntp: Option<super::NtpConfig>,
    pub configs: Vec<ResolvedConfig>,
    /// Expanded DNS groups in topological order (bootstrap deps first).
    pub dns_groups: Vec<ExpandedDnsGroup>,
    pub wireguard_endpoints: Vec<super::types::wireguard::WireguardDeviceConfig>,
    pub(crate) wireguard_bootstrap_dns: Option<std::net::SocketAddr>,
    #[cfg(target_os = "linux")]
    pub(crate) linux_wireguard: Option<super::linux_wireguard::LinuxWireguardPlan>,
    #[cfg(windows)]
    pub(crate) windows_wireguard: Option<super::windows_wireguard::WindowsWireguardPlan>,
    pub(crate) packet_plan: Option<crate::packet_router::Plan>,
    pub(crate) remote_rules: Vec<crate::rule_set::ResolvedRuleSource>,
    pub(crate) rule_cache_dir: Option<std::path::PathBuf>,
}

impl ValidatedConfigs {
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        test
    ))]
    pub(crate) fn validate_ffi_support(&self) -> std::io::Result<()> {
        #[cfg(windows)]
        require_native_process(
            self.windows_wireguard.as_ref(),
            false,
            WINDOWS_NATIVE_PROCESS,
        )?;
        #[cfg(target_os = "linux")]
        require_native_process(self.linux_wireguard.as_ref(), false, LINUX_NATIVE_PROCESS)?;
        let unsupported =
            |message: &'static str| std::io::Error::new(std::io::ErrorKind::Unsupported, message);
        if managed_tun(&self.configs) {
            return Err(unsupported(
                "managed TUN requires the CLI process lifecycle; FFI hosts must manage their own network",
            ));
        }
        self.validate_ffi_services()
    }

    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        test
    ))]
    fn validate_ffi_services(&self) -> std::io::Result<()> {
        self.control.reject_ffi()?;
        if self
            .catalog
            .as_ref()
            .is_some_and(|c| !c.selection.automatic.0.is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "automatic probe groups require the process runtime and are not supported by FFI",
            ));
        }
        Ok(())
    }
}

/// Prepares file-backed PEMs and returns validated server configs with expanded DNS groups.
///
/// This function:
/// - Builds client_groups and rule_groups from ClientConfigGroup and RuleConfigGroup entries
/// - Resolves group references using topological sort
/// - Collects named PEMs
/// - Expands DNS groups (composition, client chains) and validates them
/// - Validates all ServerConfigs and TunConfigs against the groups and PEMs
/// - Returns ValidatedConfigs containing configs and expanded DNS groups
pub fn create_server_configs(all_configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    super::compile_with_pem_paths(all_configs)
}

pub(super) fn create_server_configs_with_memory(
    all_configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
    attached_tun: bool,
    workers: WorkerCount,
    browser: &Dialer,
) -> std::io::Result<ValidatedConfigs> {
    compile_session(
        all_configs,
        memory,
        CompileOptions {
            attached_tun,
            workers,
            browser,
            embedded: false,
        },
    )
}

mod client;
mod dns_groups;
mod dns_inline;
mod dns_upstreams;
mod identity;
use super::lower::rebind_record;
mod inputs;
mod listener;
mod runtime;
mod server_auth;
mod server_proxy;
mod session;
mod tunnel;

pub(super) use client::{finish_client_config, prepare_client_config};
#[cfg(test)]
use client::{
    resolve_client_config, validate_client_proxy_config, validate_client_proxy_structure,
};
use dns_groups::*;
use dns_inline::*;
use dns_upstreams::*;
pub(super) use identity::source_xhttp;
use identity::*;
pub(crate) use identity::{
    validate_client_vision_protocol, validate_resolved_client_vision_protocol,
};
use listener::resolve_server_config;
pub(super) use runtime::refresh_catalog_clients;
#[cfg(all(test, unix))]
pub(crate) use runtime::validate_rule_bootstrap;
#[cfg(unix)]
pub(crate) use runtime::validate_rule_bootstrap_with_browser;
use runtime::*;
use server_auth::*;
pub(crate) use server_auth::{validate_resolved_server_vision, validate_server_vision};
use server_proxy::resolve_server_proxy_config;
pub(crate) use session::{CompileOptions, compile_session};
use tunnel::{TunDevice, resolve_tun_config};

const LINUX_NATIVE_PROCESS: &str =
    "global_settings.linux_wireguard requires the standalone Linux process";

struct Bindings<'a> {
    clients: &'a compiler::Groups,
    pems: &'a NamedPems,
    rules: &'a inputs::RuleGroups,
    limits: GlobalLimits,
}
impl Bindings<'_> {
    fn compile(&self, chain: ClientChain) -> std::io::Result<ResolvedClientChain> {
        self.compile_hops(chain.hops)
    }
    fn compile_hops(
        &self,
        hops: OneOrSome<super::types::rules::ClientChainHop>,
    ) -> std::io::Result<ResolvedClientChain> {
        compiler::compile_chain(hops, self.clients, self.pems, self.limits)
    }
    fn resolve(
        &self,
        rules: NoneOrSome<ConfigSelection<RuleConfig>>,
    ) -> std::io::Result<NoneOrSome<ResolvedRuleConfig>> {
        resolve_rules(rules, self.clients, self.rules, self.pems, self.limits)
    }
    fn rule(&self, rule: RuleConfig) -> std::io::Result<ResolvedRuleConfig> {
        resolve_rule_config(rule, self.clients, self.pems, self.limits)
    }
}

fn managed_tun(configs: &[ResolvedConfig]) -> bool {
    configs
        .iter()
        .any(|config| matches!(config,ResolvedConfig::TunServer(tun) if tun.auto_route))
}

pub(super) fn chain_uses_wireguard(chain: &ResolvedClientChain) -> bool {
    chain
        .hops
        .iter()
        .flat_map(super::composition::clients)
        .any(|client| client.protocol.is_wireguard())
}

pub(super) fn resolve_rule_config(
    mut rule: RuleConfig,
    client_groups: &compiler::Groups,
    named_pems: &NamedPems,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedRuleConfig> {
    rule.compile(&mut crate::rules::Compiler::default())?;
    let compiler = RuleCompiler {
        groups: client_groups,
        pems: named_pems,
        limits: global_limits,
    };
    let (action, auto) = compiler.action(rule.action, &mut rule.criteria)?;
    Ok(ResolvedRuleConfig {
        criteria: rule.criteria.with_auto_profile(auto),
        action,
    })
}

type RuleResolution = (
    ResolvedRuleActionConfig,
    Option<Box<ResolvedAutoProfileConfig>>,
);
struct RuleCompiler<'a> {
    groups: &'a compiler::Groups,
    pems: &'a NamedPems,
    limits: GlobalLimits,
}
impl RuleCompiler<'_> {
    fn action(
        &self,
        action: RuleActionConfig,
        criteria: &mut super::types::rules::RuleCriteria,
    ) -> std::io::Result<RuleResolution> {
        let RuleActionConfig::Allow {
            override_address,
            client_chains,
        } = action
        else {
            return Ok((ResolvedRuleActionConfig::Block, None));
        };
        let client_chains = self.chains(client_chains, criteria)?;
        let profiles = &self.groups.anti_dpi_profiles;
        let address = override_address.as_ref();
        let auto = resolve_rule_profiles(criteria, &client_chains, self.pems, address, profiles)?;
        let allow = ResolvedRuleActionConfig::Allow {
            override_address,
            client_chains,
        };
        Ok((allow, auto))
    }

    fn chains(
        &self,
        mut client_chains: NoneOrSome<ClientChain>,
        criteria: &mut super::types::rules::RuleCriteria,
    ) -> std::io::Result<NoneOrSome<ResolvedClientChain>> {
        if client_chains.is_unspecified() {
            client_chains = NoneOrSome::One(ClientChain::default());
        }
        if matches!(client_chains, NoneOrSome::None) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "client_chains cannot be empty; omit the field for default direct connection",
            ));
        }
        if let Some(chains) = self
            .groups
            .profiled_direct
            .bind_rule(&client_chains, criteria)?
        {
            return Ok(chains);
        }
        plan_ops::map_some(client_chains, &mut |chain| {
            compiler::compile_chain(chain.hops, self.groups, self.pems, self.limits)
        })
    }
}

fn resolve_rule_profiles(
    criteria: &mut super::types::rules::RuleCriteria,
    chains: &NoneOrSome<super::ResolvedClientChain>,
    named_pems: &NamedPems,
    override_address: Option<&NetLocation>,
    profiles: &BTreeMap<String, super::AntiDpiProfileConfig>,
) -> std::io::Result<Option<Box<ResolvedAutoProfileConfig>>> {
    let predicate = criteria
        .compiled
        .as_deref()
        .expect("rule predicate was compiled");
    if let Some(auto) = criteria.anti_dpi_auto.take() {
        if override_address.is_some() || criteria.anti_dpi.is_some() {
            return Err(super::composition::invalid(
                "anti_dpi_auto cannot be combined with anti_dpi or override_address",
            ));
        }
        return auto
            .resolve(chains, named_pems, predicate, profiles)
            .map(|config| Some(Box::new(config)));
    }
    if let Some(profile) = &criteria.anti_dpi {
        profile.validate_chains(chains)?;
        profile.validate_transport(predicate)?;
    }
    Ok(None)
}

pub(super) fn resolve_rules(
    mut rules: NoneOrSome<ConfigSelection<RuleConfig>>,
    client_groups: &compiler::Groups,
    rule_groups: &HashMap<String, Vec<RuleConfig>>,
    named_pems: &NamedPems,
    global_limits: GlobalLimits,
) -> std::io::Result<NoneOrSome<ResolvedRuleConfig>> {
    ConfigSelection::replace_none_or_some_groups(&mut rules, rule_groups)?;
    plan_ops::map_some(rules, &mut |rule| {
        resolve_rule_config(
            rule.unwrap_config(),
            client_groups,
            named_pems,
            global_limits,
        )
    })
}

fn resolve_dns_binding(dns: Option<DnsConfig>) -> Option<ResolvedDnsConfig> {
    dns.map(|dns| ResolvedDnsConfig {
        group: dns.resolved_group().map(str::to_owned),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod default_dns_tests;

#[cfg(test)]
mod hosts_tests;
