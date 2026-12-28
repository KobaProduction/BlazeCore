//! Server configuration types.

use std::{collections::HashMap, net::SocketAddr};

use serde::{Deserialize, Serialize};

use crate::address::NetLocation;
use crate::option_util::{NoneOrSome, OneOrSome};

use super::common::{
    default_reality_server_short_ids, default_reality_time_diff, default_true,
    deserialize_proxy_password, deserialize_required_proxy_password, is_false,
};
use super::dns::DnsConfig;
use super::rules::{ClientChainHop, RuleConfig};
use super::selection::ConfigSelection;
use super::shadowsocks::ShadowsocksConfig;
use super::transport::{BindLocation, ServerQuicConfig, ServerTcpConfig, Transport};

/// AnyTLS user configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsUserConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub password: String,
}

/// NaiveProxy user configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveUserConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub username: String,
    pub password: String,
}

/// NaiveProxy fallback configuration for probe resistance
///
/// Must be an absolute path to a directory to serve static files from.
/// External server fallback (http/https URLs) is no longer supported.
#[derive(Debug, Clone)]
pub struct NaiveFallbackConfig(pub std::path::PathBuf);

impl<'de> serde::Deserialize<'de> for NaiveFallbackConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let s = String::deserialize(deserializer)?;
        if s.starts_with('/') {
            Ok(NaiveFallbackConfig(std::path::PathBuf::from(s)))
        } else {
            Err(Error::custom(
                "Fallback must be an absolute path (starting with '/')",
            ))
        }
    }
}

impl serde::Serialize for NaiveFallbackConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0.display().to_string())
    }
}

// Forward declarations for client types (used in ShadowTlsRemoteHandshake)
use super::client::ClientConfig;

mod codec;
mod decode;
mod display;
mod handshake;
mod resolved;
use codec::*;
pub use handshake::*;
pub use resolved::ResolvedServerProxyConfig;

pub fn direct_allow_rule() -> NoneOrSome<ConfigSelection<RuleConfig>> {
    NoneOrSome::One(ConfigSelection::Config(RuleConfig::default()))
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerRecord<P, R, D> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff: bool,
    #[serde(flatten)]
    pub bind_location: BindLocation,
    pub protocol: P,
    #[serde(
        alias = "transport",
        default,
        skip_serializing_if = "Transport::is_default"
    )]
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_settings: Option<ServerTcpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<ServerQuicConfig>,
    #[serde(
        alias = "rule",
        default = "direct_allow_rule",
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub rules: NoneOrSome<R>,
    /// DNS configuration for this server (optional).
    /// Can reference a dns_group by name or specify inline DNS servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<D>,
}

pub type ServerConfig = ServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>, DnsConfig>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>, H: Deserialize<'de>"))]
pub struct RealityServerRecord<P, R, H> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_seed: Option<String>,
    /// X25519 private key (32 bytes, base64url encoded)
    pub private_key: String,

    /// List of valid short IDs (hex strings, 0-16 chars each)
    #[serde(alias = "short_id", default = "default_reality_server_short_ids")]
    pub short_ids: OneOrSome<String>,

    /// Fallback destination (e.g., "example.com:443")
    pub dest: NetLocation,

    /// Maximum timestamp difference in milliseconds (optional)
    #[serde(default = "default_reality_time_diff")]
    pub max_time_diff: Option<u64>,

    /// Minimum client version [major, minor, patch] (optional)
    #[serde(default)]
    pub min_client_version: Option<[u8; 3]>,

    /// Maximum client version [major, minor, patch] (optional)
    #[serde(default)]
    pub max_client_version: Option<[u8; 3]>,

    /// TLS 1.3 cipher suites to support (optional)
    /// Valid values: "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
    /// If empty or not specified, the default set is used.
    #[serde(alias = "cipher_suite", default)]
    pub cipher_suites: NoneOrSome<crate::reality::CipherSuite>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Vision detects TLS-in-TLS scenarios and switches to Direct mode for zero-copy performance.
    /// Reality provides censorship resistance while Vision provides performance optimization.
    #[serde(default)]
    pub vision: bool,
    /// Inner protocol (VLESS, Trojan, etc.)
    pub protocol: P,

    /// Client chain for connecting to dest server (for fallback connections).
    /// If not specified, connects directly to dest.
    #[serde(default)]
    pub dest_client_chain: NoneOrSome<H>,

    /// Override rules
    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

pub type RealityServerConfig =
    RealityServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>, ClientChainHop>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>"))]
pub struct TlsServerRecord<P, R> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_source: Option<String>,
    #[serde(skip)]
    pub certificate_binding: Option<std::sync::Arc<crate::certificates::Source>>,
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_legacy_tls12_cbc: bool,
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub key: String,
    #[serde(alias = "alpn_protocol", default)]
    pub alpn_protocols: NoneOrSome<String>,

    // trusted CA certs that client certs must chain to.
    // note that if a client cert chains back to a cert in this field,
    // it is validated even if the leaf certificate is not in `client_fingerprints`
    // below.
    #[serde(alias = "client_ca_cert", default)]
    pub client_ca_certs: NoneOrSome<String>,

    // sha256 fingerprint of allowed client certificates
    //
    // To generate a new ECDSA client certificate:
    // 1. Generate private key with P-256 curve:
    //    openssl ecparam -genkey -name prime256v1 -out client.key
    // 2. Create self-signed certificate:
    //    openssl req -new -x509 -nodes -key client.key -out client.crt -days 365 -subj "/CN=Client"
    //
    // Get the certificate's SHA256 fingerprint:
    //    openssl x509 -in client.crt -noout -fingerprint -sha256
    //
    // Each generated key pair will be unique. Multiple fingerprints can be specified
    // to allow multiple client certificates.
    #[serde(alias = "client_fingerprint", default)]
    pub client_fingerprints: NoneOrSome<String>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Vision detects TLS-in-TLS scenarios and switches to Direct mode for zero-copy performance.
    /// Requires TLS 1.3.
    #[serde(default)]
    pub vision: bool,
    pub protocol: P,

    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

pub type TlsServerConfig = TlsServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>"))]
pub struct WebsocketServerRecord<P, R> {
    #[serde(default)]
    pub matching_path: Option<String>,
    #[serde(default)]
    pub matching_headers: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "crate::websocket::is_zero")]
    pub max_early_data: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data_header_name: Option<String>,
    pub protocol: P,
    #[serde(default)]
    pub ping_type: WebsocketPingType,

    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

pub type WebsocketServerConfig =
    WebsocketServerRecord<ServerProxyConfig, ConfigSelection<RuleConfig>>;

#[derive(Default, Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebsocketPingType {
    Disabled,
    // Ping frames are better if the websocket (or a proxy) requires it to stop from timing
    // out because it causes the remote end to write a pong, which could prevent the connection
    // from timing out.
    // However, some clients (e.g. Quantumult-X) can't handle ping frames and disconnects when
    // one is received, so empty frames can be better for compatibility.
    #[serde(alias = "ping", alias = "ping-frame")]
    #[default]
    PingFrame,
    #[serde(alias = "empty", alias = "empty-frame")]
    EmptyFrame,
}

impl WebsocketPingType {
    pub fn is_default(&self) -> bool {
        matches!(self, WebsocketPingType::PingFrame)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ServerProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ServerProxyConfig>),
    Wireguard(Box<super::wireguard::WireguardServerConfig>),
    #[serde(alias = "splithttp")]
    Xhttp(Box<super::xhttp::XhttpServerConfig>),
    #[serde(rename = "http_router")]
    HttpRouter(Box<crate::http_router::HttpConfig>),
    Http {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_proxy_password",
            skip_serializing_if = "Option::is_none"
        )]
        password: Option<String>,
    },
    #[serde(alias = "socks5")]
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_proxy_password",
            skip_serializing_if = "Option::is_none"
        )]
        password: Option<String>,
        /// Enable UDP functionality (UDP ASSOCIATE and UDP-over-TCP).
        /// When false (default), UDP ASSOCIATE returns "command not supported".
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    #[serde(
        alias = "ss",
        deserialize_with = "deserialize_shadowsocks_server",
        serialize_with = "serialize_shadowsocks_server"
    )]
    Shadowsocks {
        config: ShadowsocksConfig,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    Snell {
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    #[serde(deserialize_with = "super::vless::deserialize_server")]
    Vless {
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        #[serde(skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled")]
        decryption: super::vless::VlessEncryptionSetting,
        #[serde(skip_serializing)]
        _invalid_encryption: (),
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption_limits: Option<super::vless::VlessEncryptionLimits>,
        udp_enabled: bool,
        /// Fallback destination for failed authentication (optional)
        /// When set, failed auth attempts are proxied here instead of rejected
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    #[serde(deserialize_with = "deserialize_trojan_server")]
    Trojan {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
    },
    Tls {
        // sni_targets is the previous field name
        #[serde(default, alias = "sni_targets", alias = "targets")]
        tls_targets: HashMap<String, TlsServerConfig>,
        // default_target is the previous field name
        #[serde(
            default,
            alias = "default_target",
            skip_serializing_if = "Option::is_none"
        )]
        default_tls_target: Option<Box<TlsServerConfig>>,
        #[serde(default)]
        shadowtls_targets: HashMap<String, ShadowTlsServerConfig>,
        #[serde(default)]
        reality_targets: HashMap<String, RealityServerConfig>,
        #[serde(default, skip_serializing_if = "HashMap::is_empty")]
        passthrough_targets: HashMap<String, crate::http_router::Target>,

        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_buffer_size: Option<usize>,
    },
    #[serde(deserialize_with = "deserialize_vmess_server")]
    Vmess {
        cipher: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        udp_enabled: bool,
    },
    /// AnyTLS inner protocol handler
    /// Used as inner protocol within TLS/Reality/etc.
    #[serde(deserialize_with = "deserialize_anytls_server")]
    Anytls {
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<OneOrSome<AnyTlsUserConfig>>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        padding_scheme: Option<Vec<String>>,
        udp_enabled: bool,
        /// Fallback destination for failed authentication (optional)
        /// When set, failed auth attempts are proxied here instead of rejected
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    #[serde(alias = "ws")]
    Websocket {
        #[serde(alias = "target")]
        targets: Box<OneOrSome<WebsocketServerConfig>>,
    },
    #[serde(alias = "forward")]
    PortForward {
        #[serde(alias = "target")]
        targets: OneOrSome<NetLocation>,
    },
    #[serde(deserialize_with = "deserialize_hysteria2_server")]
    Hysteria2 {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        udp_enabled: bool,
    },
    #[serde(alias = "tuic", deserialize_with = "deserialize_tuic_server")]
    TuicV5 {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        /// Enable 0-RTT (0.5-RTT for server) handshake for faster connection establishment.
        /// Default is false for security - 0-RTT data is vulnerable to replay attacks.
        /// See: https://blog.cloudflare.com/even-faster-connection-establishment-with-quic-0-rtt-resumption/
        zero_rtt_handshake: bool,
    },
    /// Mixed HTTP+SOCKS5 server (auto-detects protocol from first byte)
    /// Similar to mihomo's mixed-port feature.
    #[serde(alias = "http+socks", alias = "socks+http")]
    Mixed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(
            default,
            deserialize_with = "deserialize_proxy_password",
            skip_serializing_if = "Option::is_none"
        )]
        password: Option<String>,
        /// Enable UDP functionality for SOCKS5 (UDP ASSOCIATE and UDP-over-TCP)
        #[serde(default = "default_true")]
        udp_enabled: bool,
    },
    /// NaiveProxy server (HTTP/2 CONNECT with padding)
    /// Should be used within TLS for proper camouflage
    #[serde(alias = "naive", deserialize_with = "deserialize_naive_server")]
    Naiveproxy {
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<OneOrSome<NaiveUserConfig>>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        padding: bool,
        /// Absolute directory for read-only HTTP fallback.
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NaiveFallbackConfig>,
        udp_enabled: bool,
    },
}

#[cfg(test)]
mod tests;
