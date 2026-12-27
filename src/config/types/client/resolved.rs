use super::*;

fn serialize_ipv4_option_padding<S: serde::Serializer>(
    padding: &Option<blazecore_domain::endpoint::Ipv4OptionPadding>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    padding
        .map(blazecore_domain::endpoint::Ipv4OptionPadding::as_bytes)
        .serialize(serializer)
}

fn serialize_tcp_user_timeout<S: serde::Serializer>(
    timeout: &Option<TcpUserTimeout>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    timeout.map(TcpUserTimeout::as_millis).serialize(serializer)
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedClientProxyConfig {
    #[serde(rename = "sudoku_mask")]
    SudokuMask(crate::sudoku_mask::SudokuMaskConfig<ResolvedClientProxyConfig>),
    Direct {
        #[serde(skip_serializing_if = "Option::is_none")]
        max_segment_size: Option<std::num::NonZeroU16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        receive_window_clamp: Option<std::num::NonZeroU16>,
        #[serde(skip_serializing_if = "is_false")]
        udp_dont_fragment: bool,
        #[serde(skip_serializing_if = "is_false")]
        udp_allow_ipv4_fragmentation: bool,
        #[serde(
            skip_serializing_if = "Option::is_none",
            serialize_with = "serialize_ipv4_option_padding"
        )]
        udp_ipv4_option_padding_bytes: Option<blazecore_domain::endpoint::Ipv4OptionPadding>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_hop_limit: Option<std::num::NonZeroU8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_hop_limit_datagrams: Option<std::num::NonZeroU16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tcp_hop_limit: Option<std::num::NonZeroU8>,
        #[serde(
            skip_serializing_if = "Option::is_none",
            serialize_with = "serialize_tcp_user_timeout"
        )]
        tcp_user_timeout_ms: Option<TcpUserTimeout>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tcp_notsent_lowat_bytes: Option<std::num::NonZeroU32>,
        #[serde(
            skip_serializing_if = "Option::is_none",
            serialize_with = "direct_ip_family_codec::serialize"
        )]
        ip_family: Option<blazecore_domain::endpoint::DirectIpFamily>,
    },
    Wireguard(Box<crate::config::resolved::ResolvedWireguardClientConfig>),
    Hysteria2(super::super::quic_client::Hysteria2ClientConfig),
    Tuic(super::super::quic_client::TuicClientConfig),
    Http {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        resolve_hostname: bool,
        http_version: HttpVersion,
    },
    Socks {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "SocksUdpMode::is_disabled")]
        udp_mode: SocksUdpMode,
    },
    #[serde(serialize_with = "serialize_shadowsocks_client")]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    #[serde(serialize_with = "serialize_snell_client")]
    Snell {
        config: ShadowsocksConfig,
        udp_enabled: bool,
    },
    Vless {
        user_id: String,
        #[serde(skip_serializing_if = "super::super::vless::VlessEncryptionSetting::is_disabled")]
        encryption: super::super::vless::VlessEncryptionSetting,
        #[serde(rename = "decryption", skip_serializing)]
        _invalid_decryption: (),
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Trojan {
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Reality {
        #[serde(skip_serializing_if = "Option::is_none")]
        fingerprint: Option<super::super::TlsFingerprint>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mldsa65_verify: Option<String>,
        public_key: String,
        short_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        #[serde(skip_serializing_if = "NoneOrSome::is_unspecified")]
        cipher_suites: NoneOrSome<crate::reality::CipherSuite>,

        #[serde(skip_serializing_if = "is_false")]
        vision: bool,

        protocol: Box<ResolvedClientProxyConfig>,
    },
    ShadowTls {
        password: String,

        #[serde(skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        protocol: Box<ResolvedClientProxyConfig>,
    },
    Tls(crate::config::resolved::ResolvedTlsClientConfig),
    Vmess {
        cipher: String,
        user_id: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Websocket(crate::config::resolved::ResolvedWebsocketClientConfig),
    Xhttp(Box<crate::config::resolved::ResolvedXhttpClientConfig>),
    PortForward,
    Anytls {
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<Vec<String>>,
        idle_session_check_interval_secs: u32,
        idle_session_timeout_secs: u32,
        min_idle_session: usize,
        #[serde(skip_serializing_if = "is_false")]
        disable_reuse: bool,
    },
    Naiveproxy {
        username: String,
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        padding: bool,
    },
}

impl ResolvedClientProxyConfig {
    pub fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2(_) | Self::Tuic(_))
    }

    pub fn is_wireguard(&self) -> bool {
        matches!(self, Self::Wireguard(_))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, ResolvedClientProxyConfig::Direct { .. })
    }

    pub(crate) fn max_segment_size(&self) -> Option<std::num::NonZeroU16> {
        match self {
            Self::Direct {
                max_segment_size, ..
            } => *max_segment_size,
            _ => None,
        }
    }

    pub(crate) fn receive_window_clamp(&self) -> Option<std::num::NonZeroU16> {
        match self {
            Self::Direct {
                receive_window_clamp,
                ..
            } => *receive_window_clamp,
            _ => None,
        }
    }

    pub(crate) fn udp_dont_fragment(&self) -> bool {
        matches!(
            self,
            Self::Direct {
                udp_dont_fragment: true,
                ..
            }
        )
    }

    pub(crate) fn udp_hop_limit(&self) -> Option<std::num::NonZeroU8> {
        match self {
            Self::Direct { udp_hop_limit, .. } => *udp_hop_limit,
            _ => None,
        }
    }

    pub(crate) fn udp_hop_limit_datagrams(&self) -> Option<std::num::NonZeroU16> {
        match self {
            Self::Direct {
                udp_hop_limit_datagrams,
                ..
            } => *udp_hop_limit_datagrams,
            _ => None,
        }
    }

    pub(crate) fn udp_allow_ipv4_fragmentation(&self) -> bool {
        matches!(
            self,
            Self::Direct {
                udp_allow_ipv4_fragmentation: true,
                ..
            }
        )
    }

    pub(crate) fn udp_ipv4_option_padding_bytes(
        &self,
    ) -> Option<blazecore_domain::endpoint::Ipv4OptionPadding> {
        match self {
            Self::Direct {
                udp_ipv4_option_padding_bytes,
                ..
            } => *udp_ipv4_option_padding_bytes,
            _ => None,
        }
    }

    pub(crate) fn tcp_hop_limit(&self) -> Option<std::num::NonZeroU8> {
        match self {
            Self::Direct { tcp_hop_limit, .. } => *tcp_hop_limit,
            _ => None,
        }
    }

    pub(crate) fn tcp_user_timeout_ms(&self) -> Option<TcpUserTimeout> {
        match self {
            Self::Direct {
                tcp_user_timeout_ms,
                ..
            } => *tcp_user_timeout_ms,
            _ => None,
        }
    }

    pub(crate) fn tcp_notsent_lowat_bytes(&self) -> Option<std::num::NonZeroU32> {
        match self {
            Self::Direct {
                tcp_notsent_lowat_bytes,
                ..
            } => *tcp_notsent_lowat_bytes,
            _ => None,
        }
    }

    pub(crate) fn direct_ip_family(&self) -> Option<blazecore_domain::endpoint::DirectIpFamily> {
        match self {
            Self::Direct { ip_family, .. } => *ip_family,
            _ => None,
        }
    }
}
