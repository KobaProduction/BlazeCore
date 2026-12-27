//! Configuration group types (top-level Config, groups, and NamedPem).

use blazecore_domain::endpoint::DirectIpFamily;
use serde::{Deserialize, Serialize};

use crate::option_util::OneOrSome;

use super::client::ClientConfig;
use super::dns::DnsConfigGroup;
use super::global::GlobalSettings;
use super::rules::{ClientChain, ClientChainHop, RuleConfig};
use super::selection::ConfigSelection;
use super::server::ServerConfig;
use super::tun::TunConfig;

#[cfg(test)]
mod decode;
#[cfg(test)]
mod group_type_tests;
mod named_pem;
mod rule_groups;
use rule_groups::{policy_rules, serialize_source_rules, source_rules};

/// A named group of client proxies.
///
/// Groups can reference other groups using `ConfigSelection::GroupName`.
/// Group references are resolved using topological sort during validation.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(try_from = "RawClientGroup")]
pub struct ClientConfigGroup {
    pub client_group: String,
    #[serde(flatten)]
    pub group_type: GroupType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    pub client_chains: OneOrSome<ClientGroupMember>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectOutboundConfig {
    pub(crate) client_group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) anti_dpi: Option<super::super::anti_dpi::ProfileBinding>,
    pub(crate) client_chain: ConfigSelection<ClientConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_segment_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) receive_window_clamp: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) udp_dont_fragment: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) udp_allow_ipv4_fragmentation: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) udp_ipv4_option_padding_bytes: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) udp_hop_limit: Option<std::num::NonZeroU8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) udp_hop_limit_datagrams: Option<std::num::NonZeroU16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) tcp_hop_limit: Option<std::num::NonZeroU8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) tcp_user_timeout_ms: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) tcp_notsent_lowat_bytes: Option<std::num::NonZeroU32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::client::direct_ip_family_codec"
    )]
    pub(crate) ip_family: Option<DirectIpFamily>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) tcp_inspection_timeout_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub(crate) tcp_inspection_max_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) tcp_reject_before_dial: bool,
}

#[derive(Debug, Clone)]
pub enum ClientGroupMember {
    Client(ConfigSelection<ClientConfig>),
    Chain {
        name: Option<String>,
        chain: ClientChain,
    },
}

impl From<ConfigSelection<ClientConfig>> for ClientGroupMember {
    fn from(client: ConfigSelection<ClientConfig>) -> Self {
        Self::Client(client)
    }
}

impl ClientGroupMember {
    fn from_chain(name: Option<String>, chain: ClientChain) -> Self {
        // Unnamed single-hop wrappers retain the referenced group or client's identity.
        if name.is_none() && chain.hops.iter().count() == 1 {
            let hop = chain.hops.into_vec().pop().unwrap();
            return match hop {
                ClientChainHop::Single(client) => Self::Client(client),
                hop => Self::Chain {
                    name,
                    chain: ClientChain {
                        hops: OneOrSome::One(hop),
                    },
                },
            };
        }
        Self::Chain { name, chain }
    }

    pub(crate) fn into_chain(self) -> ClientChain {
        match self {
            Self::Client(client) => ClientChain {
                hops: OneOrSome::One(ClientChainHop::Single(client)),
            },
            Self::Chain { chain, .. } => chain,
        }
    }

    pub(crate) fn explicit_name(&self) -> Option<&str> {
        match self {
            Self::Client(ConfigSelection::GroupName(name)) => Some(name),
            Self::Client(ConfigSelection::Config(client)) => client.name.as_deref(),
            Self::Chain { name, .. } => name.as_deref(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainFields {
    name: Option<String>,
    chain: OneOrSome<ClientChainHop>,
}

impl<'de> Deserialize<'de> for ClientGroupMember {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = serde_json::Value::deserialize(deserializer)?;
        if value
            .as_object()
            .is_some_and(|map| map.contains_key("chain"))
        {
            let fields: ChainFields = serde_json::from_value(value).map_err(D::Error::custom)?;
            Ok(Self::from_chain(
                fields.name,
                ClientChain { hops: fields.chain },
            ))
        } else {
            serde_json::from_value(value)
                .map(|chain| Self::from_chain(None, chain))
                .map_err(D::Error::custom)
        }
    }
}

impl Serialize for ClientGroupMember {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        match self {
            Self::Client(client) => map.serialize_entry("chain", &[client])?,
            Self::Chain { name, chain } => {
                if let Some(name) = name {
                    map.serialize_entry("name", name)?;
                }
                map.serialize_entry("chain", &chain.hops.iter().collect::<Vec<_>>())?;
            }
        }
        map.end()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum GroupType {
    #[default]
    RoundRobin,
    Selector,
    UrlTest(UrlTestConfig),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UrlTestConfig {
    pub url: String,
    pub interval: u64,
    pub timeout: u64,
    pub tolerance: u16,
    pub lazy: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClientGroup {
    client_group: String,
    #[serde(rename = "type", default = "default_group_type")]
    kind: String,
    default: Option<String>,
    #[serde(
        default,
        alias = "client_chain",
        deserialize_with = "deserialize_present"
    )]
    client_chains: Option<OneOrSome<ClientGroupMember>>,
    #[serde(
        default,
        alias = "client_proxy",
        deserialize_with = "deserialize_present"
    )]
    client_proxies: Option<OneOrSome<ConfigSelection<ClientConfig>>>,
    url: Option<String>,
    interval: Option<u64>,
    timeout: Option<u64>,
    tolerance: Option<u16>,
    lazy: Option<bool>,
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn default_group_type() -> String {
    "round-robin".into()
}

impl TryFrom<RawClientGroup> for ClientConfigGroup {
    type Error = String;

    fn try_from(mut raw: RawClientGroup) -> Result<Self, Self::Error> {
        let client_chains = raw.take_chains()?;
        let group_type = raw.group_type()?;
        Ok(Self {
            client_group: raw.client_group,
            group_type,
            default: raw.default,
            client_chains,
        })
    }
}

impl RawClientGroup {
    fn take_chains(&mut self) -> Result<OneOrSome<ClientGroupMember>, String> {
        let chains = match (self.client_chains.take(), self.client_proxies.take()) {
            (Some(_), Some(_)) => {
                return Err("cannot specify both client_proxy/client_proxies and client_chain/client_chains in a client group".into());
            }
            (Some(chains), None) => chains,
            (None, Some(proxies)) => legacy_members(proxies),
            (None, None) => return Err("client group requires client_chain/client_chains".into()),
        };
        Ok(chains)
    }
    fn group_type(&mut self) -> Result<GroupType, String> {
        let kind = self.kind.as_str();
        if kind != "selector" && self.default.is_some() {
            return Err("default is only valid for selector groups".into());
        }
        if kind != "url-test" && self.has_probe_settings() {
            return Err("url, interval, timeout, tolerance and lazy require type: url-test".into());
        }
        let group_type = match kind {
            "round-robin" => GroupType::RoundRobin,
            "selector" => GroupType::Selector,
            "url-test" => GroupType::UrlTest(self.url_test()?),
            _ => return Err(format!("unknown client group type: {kind}")),
        };
        Ok(group_type)
    }
    fn has_probe_settings(&self) -> bool {
        self.url.is_some()
            || self.interval.is_some()
            || self.timeout.is_some()
            || self.tolerance.is_some()
            || self.lazy.is_some()
    }
    fn url_test(&mut self) -> Result<UrlTestConfig, String> {
        let config = UrlTestConfig {
            url: self.url.take().ok_or("url-test requires url")?,
            interval: self.interval.unwrap_or(300),
            timeout: self.timeout.unwrap_or(5000),
            tolerance: self.tolerance.unwrap_or(50),
            lazy: self.lazy.unwrap_or(true),
        };
        config.validate().map_err(|error| error.to_string())?;
        Ok(config)
    }
}

fn legacy_members(
    proxies: OneOrSome<ConfigSelection<ClientConfig>>,
) -> OneOrSome<ClientGroupMember> {
    log::warn!(
        "client_proxy/client_proxies is deprecated; use client_chain/client_chains. \
                     Preserve group alternatives with explicit wrappers: [{{chain: [a]}}, {{chain: [b]}}]; \
                     a bare [a, b] now specifies sequential hops."
    );
    match proxies {
        OneOrSome::One(proxy) => OneOrSome::One(ClientGroupMember::Client(proxy)),
        OneOrSome::Some(proxies) => {
            OneOrSome::Some(proxies.into_iter().map(ClientGroupMember::Client).collect())
        }
    }
}

impl UrlTestConfig {
    pub fn validate(&self) -> std::io::Result<()> {
        if !(1..=86_400).contains(&self.interval)
            || !(1..=60_000).contains(&self.timeout)
            || self.timeout > self.interval * 1000
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "url-test interval must be 1..86400 seconds; timeout 1..60000 ms and no longer than interval",
            ));
        }
        crate::control::probes::ProbeQuery::parse(
            &std::collections::HashMap::from([
                ("url".into(), self.url.clone()),
                ("timeout".into(), self.timeout.to_string()),
            ]),
            true,
        )?
        .validate_automatic_target()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfigGroup {
    pub rule_group: String,
    #[serde(alias = "rule", deserialize_with = "policy_rules")]
    pub rules: OneOrSome<RuleConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSourceGroup {
    pub rule_source_group: String,
    #[serde(
        alias = "rule",
        deserialize_with = "source_rules",
        serialize_with = "serialize_source_rules"
    )]
    pub rules: Vec<crate::rules::Expression>,
}

#[derive(Debug, Clone)]
pub struct NamedPem {
    pub pem: String, // The name identifier
    pub source: PemSource,
}

#[derive(Debug, Clone)]
pub enum PemSource {
    Path(String),
    Data(String),
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum Config {
    ClashApi(super::ClashApiConfig),
    CacheFile(super::CacheFileConfig),
    CertificateSource(crate::certificates::NamedSource),
    GlobalSettings(#[serde(serialize_with = "serialize_global")] GlobalSettings),
    Server(ServerConfig),
    /// TUN device server - accepts IP packets from a TUN device.
    /// This is separate from Server because TUN doesn't use bind_location or transport.
    TunServer(TunConfig),
    ClientConfigGroup(ClientConfigGroup),
    DirectOutbound(Box<DirectOutboundConfig>),
    RuleConfigGroup(RuleConfigGroup),
    RuleSourceGroup(RuleSourceGroup),
    DnsConfigGroup(DnsConfigGroup),
    NamedPem(NamedPem),
}

fn serialize_global<S: serde::Serializer>(
    settings: &GlobalSettings,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(1))?;
    map.serialize_entry("global_settings", settings)?;
    map.end()
}

#[cfg(test)]
mod tests;
