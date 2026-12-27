use super::*;

impl ClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop && !self.protocol.is_direct())
    }
}

impl crate::config::resolved::ResolvedClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop && !self.protocol.is_direct())
    }
}

impl<P> ClientRecord<P> {
    fn validate_quic_key_exchange_settings(&self, eligible_hop: bool) -> std::io::Result<()> {
        let explicit_groups = self
            .quic_settings
            .as_ref()
            .is_some_and(|settings| !settings.key_exchange_groups.is_default());
        if explicit_groups && (!eligible_hop || self.transport != Transport::Quic) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC key_exchange_groups requires a non-direct client at chain hop 0 with transport: quic",
            ));
        }
        Ok(())
    }
}

impl ResolvedClientProxyConfig {
    /// UDP support of a validated leaf, independent of its position or runtime resources.
    pub(crate) fn supports_udp(&self) -> bool {
        match self {
            Self::Tls(config) => config.protocol.supports_udp_inside(config.vision),
            Self::Reality {
                protocol, vision, ..
            } => protocol.supports_udp_inside(*vision),
            Self::ShadowTls { protocol, .. } => protocol.supports_udp(),
            Self::SudokuMask(config) => config.protocol.supports_udp(),
            Self::Websocket(config) => config.protocol.supports_udp(),
            Self::Xhttp(config) => config.protocol.supports_udp(),
            Self::Vless {
                udp_enabled, h2mux, ..
            }
            | Self::Vmess {
                udp_enabled, h2mux, ..
            } => *udp_enabled || h2mux.is_some(),
            Self::Trojan { h2mux, .. } => h2mux.is_some(),
            _ => self.unmuxed_udp_enabled(),
        }
    }
    fn unmuxed_udp_enabled(&self) -> bool {
        match self {
            Self::Direct { .. } | Self::Wireguard(_) => true,
            Self::Socks { udp_mode, .. } => !udp_mode.is_disabled(),
            Self::Shadowsocks { udp_enabled, .. }
            | Self::Snell { udp_enabled, .. }
            | Self::Anytls { udp_enabled, .. } => *udp_enabled,
            Self::Hysteria2(config) => config.udp_enabled,
            Self::Tuic(config) => config.udp_enabled,
            _ => false,
        }
    }

    pub(crate) fn datagram_support(&self) -> blazecore_domain::graph::DatagramSupport {
        use blazecore_domain::graph::DatagramSupport;
        match (self.supports_udp(), self.requires_udp_carrier()) {
            (false, _) => DatagramSupport::Unavailable,
            (true, false) => DatagramSupport::Independent,
            (true, true) => DatagramSupport::RequiresPrefix,
        }
    }

    pub(crate) fn requires_udp_carrier(&self) -> bool {
        match self {
            Self::Socks { udp_mode, .. } => *udp_mode == SocksUdpMode::Associate,
            Self::Tls(config) => config.protocol.requires_udp_carrier(),
            Self::Reality { protocol, .. } | Self::ShadowTls { protocol, .. } => {
                protocol.requires_udp_carrier()
            }
            Self::SudokuMask(config) => config.protocol.requires_udp_carrier(),
            Self::Websocket(config) => config.protocol.requires_udp_carrier(),
            Self::Xhttp(config) => config.protocol.requires_udp_carrier(),
            _ => false,
        }
    }

    fn supports_udp_inside(&self, vision: bool) -> bool {
        if vision {
            // TLS/REALITY Vision uses the VLESS framing directly.
            matches!(
                self,
                Self::Vless {
                    udp_enabled: true,
                    ..
                }
            )
        } else {
            self.supports_udp()
        }
    }
}
