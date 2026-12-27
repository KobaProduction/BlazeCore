//! DNS configuration types.

use serde::{Deserialize, Serialize};

use crate::config::types::rules::ClientChain;
use crate::dns::IpStrategy;
use crate::option_util::NoneOrSome;

/// Default timeout for DNS resolution in seconds.
fn default_timeout_secs() -> u32 {
    5
}

/// Default connect timeout for DNS upstream connections in seconds.
fn default_connect_timeout_secs() -> u32 {
    5
}

/// Default number of retry attempts for custom DNS groups.
/// Lower than hickory's default to avoid turning transient failures into slow successes.
fn default_attempts() -> usize {
    1
}

/// Rejects explicit null; Serde defaults an omitted field to None.
fn deserialize_native_cache_secs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    u32::deserialize(deserializer).map(Some)
}

/// A DNS server specification in config.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum DnsServerSpec {
    /// Simple URL string: "system", "udp://8.8.8.8", etc.
    /// Must be IP-based (no hostnames). Cannot have bootstrap_url.
    Simple(String),
    /// Object with URL and optional client_chain, bootstrap_url, server_name, ip_strategy.
    WithOptions {
        url: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domains: Vec<String>,
        #[serde(default, skip_serializing_if = "super::common::is_false")]
        skip_fallback: bool,
        #[serde(default, skip_serializing_if = "super::common::is_false")]
        final_query: bool,
        #[serde(default, alias = "client_chains")]
        client_chain: NoneOrSome<ClientChain>,
        /// Bootstrap resolver for hostname resolution.
        /// Can be a URL string (e.g., "udp://8.8.8.8") or a dns_group name.
        #[serde(default)]
        bootstrap_url: Option<String>,
        /// SNI server name override for TLS/HTTPS. Defaults to hostname from URL.
        #[serde(default)]
        server_name: Option<String>,
        /// IP lookup strategy for DNS resolution. Defaults to ipv4_and_ipv6.
        #[serde(default)]
        ip_strategy: IpStrategy,
        /// Timeout for DNS resolution in seconds. Defaults to 5. Set to 0 to disable.
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u32,
        /// Timeout for establishing connections to DNS upstreams in seconds.
        /// Defaults to 5. Separate from timeout_secs which covers the full request.
        /// For plain `tcp://` upstreams, hickory also passes the request timeout
        /// into `connect_tcp`, so the runtime uses the shorter of that value and
        /// this connect timeout.
        #[serde(default = "default_connect_timeout_secs")]
        connect_timeout_secs: u32,
        /// Number of retry attempts for failed queries. Defaults to 1.
        #[serde(default = "default_attempts")]
        attempts: usize,
        /// Fixed OS/NSS lookup memoization window. System only; omitted or 0 disables it.
        #[serde(
            default,
            deserialize_with = "deserialize_native_cache_secs",
            skip_serializing_if = "Option::is_none"
        )]
        native_cache_secs: Option<u32>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct ServerPolicy {
    pub domains: Vec<String>,
    pub skip_fallback: bool,
    pub final_query: bool,
}

impl DnsServerSpec {
    pub(crate) fn policy(&self) -> ServerPolicy {
        match self {
            Self::Simple(_) => ServerPolicy::default(),
            Self::WithOptions {
                domains,
                skip_fallback,
                final_query,
                ..
            } => ServerPolicy {
                domains: domains.clone(),
                skip_fallback: *skip_fallback,
                final_query: *final_query,
            },
        }
    }

    /// Check if a string looks like a DNS URL (has known scheme) vs a group reference.
    fn is_url_string(s: &str) -> bool {
        s == "system" || s.contains("://")
    }

    /// Get the group name if this is a group reference.
    pub fn as_group_ref(&self) -> Option<&str> {
        if let Self::Simple(s) = self
            && !Self::is_url_string(s)
        {
            return Some(s);
        }
        None
    }

    /// Get the URL string from this spec.
    /// Panics if called on a group reference - use as_group_ref() to check first.
    pub fn url(&self) -> &str {
        match self {
            Self::Simple(s) => {
                debug_assert!(Self::is_url_string(s), "called url() on group reference");
                s
            }
            Self::WithOptions { url, .. } => url,
        }
    }

    /// Get the client_chain.
    pub fn client_chains(&self) -> &NoneOrSome<ClientChain> {
        static NONE: NoneOrSome<ClientChain> = NoneOrSome::None;
        if let Self::WithOptions { client_chain, .. } = self {
            client_chain
        } else {
            &NONE
        }
    }

    /// Get the bootstrap_url if present.
    pub fn bootstrap_url(&self) -> Option<&str> {
        if let Self::WithOptions { bootstrap_url, .. } = self {
            bootstrap_url.as_deref()
        } else {
            None
        }
    }

    /// Get the server_name override if present.
    pub fn server_name(&self) -> Option<&str> {
        if let Self::WithOptions { server_name, .. } = self {
            server_name.as_deref()
        } else {
            None
        }
    }

    /// Get the ip_strategy (defaults to Ipv4AndIpv6 for Simple variant).
    pub fn ip_strategy(&self) -> IpStrategy {
        if let Self::WithOptions { ip_strategy, .. } = self {
            *ip_strategy
        } else {
            IpStrategy::default()
        }
    }

    /// Get the timeout in seconds (defaults to 5 for Simple variant).
    /// Returns 0 if timeout is disabled.
    pub fn timeout_secs(&self) -> u32 {
        if let Self::WithOptions { timeout_secs, .. } = self {
            *timeout_secs
        } else {
            default_timeout_secs()
        }
    }

    /// Get the connect timeout in seconds (defaults to 5 for Simple variant).
    pub fn connect_timeout_secs(&self) -> u32 {
        if let Self::WithOptions {
            connect_timeout_secs,
            ..
        } = self
        {
            *connect_timeout_secs
        } else {
            default_connect_timeout_secs()
        }
    }

    /// Get the number of retry attempts (defaults to 1 for Simple variant).
    pub fn attempts(&self) -> usize {
        if let Self::WithOptions { attempts, .. } = self {
            *attempts
        } else {
            default_attempts()
        }
    }

    /// Keeps omission distinct from an explicit zero for system-only validation.
    pub fn native_cache_secs(&self) -> Option<u32> {
        if let Self::WithOptions {
            native_cache_secs, ..
        } = self
        {
            *native_cache_secs
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRole {
    Direct,
    Proxy,
    Routing,
    ProxyBootstrap,
}

#[derive(Clone, Debug, Default)]
pub struct GroupPolicy {
    pub(crate) probe_default: bool,
    pub roles: Vec<DnsRole>,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub enable_parallel_query: bool,
}

/// DNS group configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfigGroup {
    #[serde(skip)]
    pub policy: GroupPolicy,
    pub dns_group: String,
    #[serde(default, skip_serializing_if = "crate::dns::StaticHosts::is_empty")]
    pub hosts: crate::dns::StaticHosts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpConfig>,
    #[serde(alias = "dns_server")]
    pub dns_servers: NoneOrSome<DnsServerSpec>,
}

/// DNS configuration for servers.
/// The `servers` field can be a group name, inline specs, or None (underlying system resolver).
/// After validation, `servers` is mutated to a single group name reference.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(skip)]
    pub policy: GroupPolicy,
    #[serde(default, skip_serializing_if = "crate::dns::StaticHosts::is_empty")]
    pub hosts: crate::dns::StaticHosts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpConfig>,
    #[serde(default, alias = "server")]
    pub servers: NoneOrSome<DnsServerSpec>,
}

impl DnsConfig {
    /// Get the resolved group name after validation.
    /// Returns None if servers was None/Unspecified (use default system resolver).
    /// Panics if called before validation or if servers wasn't resolved properly.
    pub fn resolved_group(&self) -> Option<&str> {
        match &self.servers {
            NoneOrSome::Unspecified | NoneOrSome::None => None,
            NoneOrSome::One(spec) => Some(
                spec.as_group_ref()
                    .expect("DnsConfig.servers should be a single group name after validation"),
            ),
            NoneOrSome::Some(_) => {
                panic!("DnsConfig.servers should be a single group name after validation")
            }
        }
    }
}

/// A DNS server spec with all group references expanded.
/// Client chains contain actual ClientConfig objects, not group names.
#[derive(Debug, Clone)]
pub struct ExpandedDnsSpec {
    pub policy: ServerPolicy,
    pub url: String,
    pub server_name: Option<String>,
    /// Client chains with all group refs resolved to configs.
    pub client_chains: Vec<crate::config::resolved::ResolvedClientChain>,
    /// Bootstrap resolver URL or group name. Groups are resolved at runtime.
    pub bootstrap_url: Option<String>,
    pub ip_strategy: IpStrategy,
    /// Timeout for DNS resolution in seconds. 0 means no timeout.
    pub timeout_secs: u32,
    /// Timeout for establishing connections to DNS upstreams in seconds.
    pub connect_timeout_secs: u32,
    /// Number of retry attempts for failed queries.
    pub attempts: usize,
    /// Fixed system lookup memoization window in seconds. 0 disables it.
    pub native_cache_secs: u32,
}

/// A DNS group with all specs expanded.
#[derive(Debug, Clone)]
pub struct ExpandedDnsGroup {
    pub policy: GroupPolicy,
    pub name: String,
    pub hosts: crate::dns::StaticHosts,
    pub specs: Vec<ExpandedDnsSpec>,
    pub fake_ip: Option<crate::dns::fake_ip::FakeIpOptions>,
    pub use_default_resolver: bool,
}

#[cfg(test)]
mod tests;
