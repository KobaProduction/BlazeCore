use super::*;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedServerProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ResolvedServerProxyConfig>),
    Wireguard(Box<crate::config::resolved::ResolvedWireguardServerConfig>),
    Xhttp(Box<crate::config::resolved::ResolvedXhttpServerConfig>),
    #[serde(rename = "http_router")]
    HttpRouter(Box<crate::http_router::HttpConfig>),
    Http {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Socks {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        udp_enabled: bool,
    },
    #[serde(serialize_with = "serialize_shadowsocks_server")]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    Snell {
        cipher: String,
        password: String,
        udp_enabled: bool,
    },
    Vless {
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        #[serde(skip_serializing_if = "super::super::vless::VlessEncryptionSetting::is_disabled")]
        decryption: super::super::vless::VlessEncryptionSetting,
        #[serde(rename = "encryption", skip_serializing)]
        _invalid_encryption: (),
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption_limits: Option<super::super::vless::VlessEncryptionLimits>,
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    Trojan {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
    },
    Tls {
        tls_targets: HashMap<String, crate::config::resolved::ResolvedTlsServerConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        default_tls_target: Option<Box<crate::config::resolved::ResolvedTlsServerConfig>>,
        shadowtls_targets: HashMap<String, crate::config::resolved::ResolvedShadowTlsServerConfig>,
        reality_targets: HashMap<String, crate::config::resolved::ResolvedRealityServerConfig>,
        #[serde(skip_serializing_if = "HashMap::is_empty")]
        passthrough_targets: HashMap<String, crate::http_router::Target>,

        #[serde(skip_serializing_if = "Option::is_none")]
        tls_buffer_size: Option<usize>,
    },
    Vmess {
        cipher: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        managed_users: bool,
        udp_enabled: bool,
    },
    Anytls {
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<OneOrSome<AnyTlsUserConfig>>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        padding_scheme: Option<Vec<String>>,
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NetLocation>,
    },
    Websocket {
        targets: Box<OneOrSome<crate::config::resolved::ResolvedWebsocketServerConfig>>,
    },
    PortForward {
        targets: OneOrSome<NetLocation>,
    },
    Hysteria2 {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        udp_enabled: bool,
    },
    TuicV5 {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        zero_rtt_handshake: bool,
    },
    Mixed {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        udp_enabled: bool,
    },
    Naiveproxy {
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<OneOrSome<NaiveUserConfig>>,
        #[serde(skip_serializing_if = "is_false")]
        managed_users: bool,
        padding: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        fallback: Option<NaiveFallbackConfig>,
        udp_enabled: bool,
    },
}
