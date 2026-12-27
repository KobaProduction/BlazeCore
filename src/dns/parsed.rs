//! Parsed and validated DNS server configuration types.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use hickory_resolver::config::LookupIpStrategy;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::client_proxy_chain::ClientChainGroup;
use crate::resolver::Resolver;

/// IP lookup strategy for DNS resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpStrategy {
    /// Only query A records (IPv4).
    Ipv4Only,
    /// Only query AAAA records (IPv6).
    Ipv6Only,
    /// Query A and AAAA in parallel by default.
    #[default]
    Ipv4AndIpv6,
    /// Query A first, fall back to AAAA.
    Ipv4ThenIpv6,
    /// Query AAAA first, fall back to A.
    Ipv6ThenIpv4,
}

impl IpStrategy {
    /// Convert to hickory's LookupIpStrategy.
    pub fn to_hickory(self) -> LookupIpStrategy {
        match self {
            Self::Ipv4Only => LookupIpStrategy::Ipv4Only,
            Self::Ipv6Only => LookupIpStrategy::Ipv6Only,
            Self::Ipv4AndIpv6 => LookupIpStrategy::Ipv4AndIpv6,
            Self::Ipv4ThenIpv6 => LookupIpStrategy::Ipv4thenIpv6,
            Self::Ipv6ThenIpv4 => LookupIpStrategy::Ipv6thenIpv4,
        }
    }
}

/// Parsed DNS server with chain group, bootstrap resolver, and IP strategy.
#[derive(Debug)]
pub struct ParsedDnsServerEntry {
    pub server: ParsedDnsServer,
    /// Always present - direct chain if no client_chain configured.
    pub client_chain: Arc<ClientChainGroup>,
    /// Bootstrap resolver for proxy hostname resolution at runtime.
    pub bootstrap_resolver: Arc<dyn Resolver>,
    /// IP lookup strategy (IPv4/IPv6 selection).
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

/// Parsed and validated DNS server configuration.
/// The addr field is always a resolved IP address.
#[derive(Debug, Clone)]
pub enum ParsedDnsServer {
    /// System resolver (NativeResolver).
    System,

    /// UDP DNS server.
    Udp { addr: SocketAddr },

    /// TCP DNS server.
    Tcp { addr: SocketAddr },

    /// DNS-over-TLS.
    Tls {
        addr: SocketAddr,
        server_name: Arc<str>,
    },

    /// DNS-over-HTTPS.
    Https {
        addr: SocketAddr,
        server_name: Arc<str>,
        path: Arc<str>,
    },

    /// DNS-over-HTTP/3.
    H3 {
        addr: SocketAddr,
        server_name: Arc<str>,
        path: Arc<str>,
    },
}

/// Host parsed from a DNS URL - can be IP or hostname.
#[derive(Debug, Clone)]
pub enum DnsHost {
    Ip(IpAddr),
    Hostname(String),
}

impl DnsHost {
    /// Get the hostname string if this is a hostname, None if IP.
    pub fn as_hostname(&self) -> Option<&str> {
        match self {
            Self::Hostname(s) => Some(s),
            Self::Ip(_) => None,
        }
    }
}

/// Intermediate parsed DNS URL that might have a hostname (not yet resolved).
#[derive(Debug, Clone)]
pub enum ParsedDnsUrl {
    /// System resolver.
    System,

    /// UDP DNS server.
    Udp { host: DnsHost, port: u16 },

    /// TCP DNS server.
    Tcp { host: DnsHost, port: u16 },

    /// DNS-over-TLS.
    Tls {
        host: DnsHost,
        port: u16,
        server_name: String,
    },

    /// DNS-over-HTTPS.
    Https {
        host: DnsHost,
        port: u16,
        server_name: String,
        path: String,
    },

    /// DNS-over-HTTP/3.
    H3 {
        host: DnsHost,
        port: u16,
        server_name: String,
        path: String,
    },
}

impl ParsedDnsUrl {
    /// Parse a DNS server URL string. Host can be IP or hostname.
    pub fn parse(url_str: &str) -> Result<Self, DnsConfigError> {
        Self::parse_with_server_name(url_str, None)
    }

    /// Parse a DNS server URL string with optional server_name override.
    pub fn parse_with_server_name(
        url_str: &str,
        server_name_override: Option<&str>,
    ) -> Result<Self, DnsConfigError> {
        if url_str == "system" {
            return Ok(Self::System);
        }

        let url = Url::parse(url_str)
            .map_err(|e| DnsConfigError::InvalidUrl(url_str.to_string(), e.to_string()))?;

        let url_host = url
            .host()
            .ok_or_else(|| DnsConfigError::MissingHost(url_str.to_string()))?;

        // server_name defaults to the host string from URL
        let server_name = server_name_override
            .map(String::from)
            .unwrap_or_else(|| url_host.to_string());

        let host = Self::parse_host(url_host);
        Self::from_url(&url, host, server_name)
    }
    fn parse_host(url_host: Host<&str>) -> DnsHost {
        match url_host {
            Host::Ipv4(ip) => DnsHost::Ip(ip.into()),
            Host::Ipv6(ip) => DnsHost::Ip(ip.into()),
            // Non-special schemes such as tcp report IPv4 literals as domains.
            Host::Domain(host) => match host.parse::<IpAddr>() {
                Ok(ip) => DnsHost::Ip(ip),
                Err(_) => DnsHost::Hostname(host.to_string()),
            },
        }
    }
    fn from_url(url: &Url, host: DnsHost, server_name: String) -> Result<Self, DnsConfigError> {
        let port = url.port().unwrap_or(53);
        match url.scheme() {
            "udp" => Ok(Self::Udp { host, port }),
            "tcp" => Ok(Self::Tcp { host, port }),
            "tls" => {
                let port = url.port().unwrap_or(853);
                Ok(Self::Tls {
                    host,
                    port,
                    server_name,
                })
            }
            "https" | "h3" => Ok(Self::web(url, host, server_name)),
            scheme => Err(DnsConfigError::UnsupportedScheme(scheme.to_string())),
        }
    }
    fn web(url: &Url, host: DnsHost, server_name: String) -> Self {
        let port = url.port().unwrap_or(443);
        let path = url.path().to_string();
        if url.scheme() == "h3" {
            Self::H3 {
                host,
                port,
                server_name,
                path,
            }
        } else {
            Self::Https {
                host,
                port,
                server_name,
                path,
            }
        }
    }

    /// Returns true if this URL contains a hostname (needs resolution).
    pub fn has_hostname(&self) -> bool {
        self.hostname().is_some()
    }

    /// Returns the hostname if this URL contains one, None if IP or system.
    pub fn hostname(&self) -> Option<&str> {
        match self {
            Self::System => None,
            Self::Udp { host, .. }
            | Self::Tcp { host, .. }
            | Self::Tls { host, .. }
            | Self::Https { host, .. }
            | Self::H3 { host, .. } => host.as_hostname(),
        }
    }

    /// Convert to ParsedDnsServer with a resolved IP address.
    pub fn to_parsed_server(
        &self,
        resolved_ip: Option<IpAddr>,
    ) -> Result<ParsedDnsServer, DnsConfigError> {
        let (host, port) = match self {
            Self::System => return Ok(ParsedDnsServer::System),
            Self::Udp { host, port }
            | Self::Tcp { host, port }
            | Self::Tls { host, port, .. }
            | Self::Https { host, port, .. }
            | Self::H3 { host, port, .. } => (host, port),
        };
        let addr = SocketAddr::new(Self::get_ip(host, resolved_ip)?, *port);
        Ok(self.with_addr(addr))
    }
    fn with_addr(&self, addr: SocketAddr) -> ParsedDnsServer {
        match self {
            Self::System => ParsedDnsServer::System,
            Self::Udp { .. } => ParsedDnsServer::Udp { addr },
            Self::Tcp { .. } => ParsedDnsServer::Tcp { addr },
            Self::Tls { server_name, .. } => ParsedDnsServer::Tls {
                addr,
                server_name: server_name.as_str().into(),
            },
            Self::Https {
                server_name, path, ..
            } => Self::web_server(addr, server_name, path, false),
            Self::H3 {
                server_name, path, ..
            } => Self::web_server(addr, server_name, path, true),
        }
    }
    fn web_server(addr: SocketAddr, server_name: &str, path: &str, h3: bool) -> ParsedDnsServer {
        let server_name = Arc::from(server_name);
        let path = Arc::from(path);
        if h3 {
            ParsedDnsServer::H3 {
                addr,
                server_name,
                path,
            }
        } else {
            ParsedDnsServer::Https {
                addr,
                server_name,
                path,
            }
        }
    }

    fn get_ip(host: &DnsHost, resolved_ip: Option<IpAddr>) -> Result<IpAddr, DnsConfigError> {
        match host {
            DnsHost::Ip(ip) => Ok(*ip),
            DnsHost::Hostname(hostname) => {
                resolved_ip.ok_or_else(|| DnsConfigError::HostnameNotResolved(hostname.clone()))
            }
        }
    }
}

/// Errors that can occur when parsing DNS configuration.
#[derive(Debug)]
pub enum DnsConfigError {
    InvalidUrl(String, String),
    MissingHost(String),
    HostnameNotResolved(String),
    UnsupportedScheme(String),
}

impl std::fmt::Display for DnsConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(url, err) => write!(f, "invalid DNS URL '{}': {}", url, err),
            Self::MissingHost(url) => write!(f, "DNS URL missing host: {}", url),
            Self::HostnameNotResolved(host) => {
                write!(f, "hostname not resolved: {}", host)
            }
            Self::UnsupportedScheme(scheme) => write!(f, "unsupported DNS scheme: {}", scheme),
        }
    }
}

impl std::error::Error for DnsConfigError {}

#[cfg(test)]
mod tests;
