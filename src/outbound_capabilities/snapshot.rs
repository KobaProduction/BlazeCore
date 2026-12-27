use super::*;
pub fn snapshot() -> OutboundCapabilities {
    OutboundCapabilities {
        schema_version: 1,
        target: env!("BLAZECORE_TARGET"),
        anti_dpi: anti_dpi(),
        direct: direct(),
        manual_probe: manual_probe(),
    }
}
fn protocol_maps() -> ProtocolMapCapabilities {
    ProtocolMapCapabilities {
        tcp: &["tls", "http"],
        udp: &["quic", "discord", "stun", "wireguard", "dtls"],
        actions: &["pass", "reject"],
    }
}

fn quic_reorder() -> QuicReorderCapabilities {
    QuicReorderCapabilities {
        hold_ms: NumericSetting {
            min: QuicReorderBudget::MIN_HOLD_MS,
            max: QuicReorderBudget::MAX_HOLD_MS,
            default: QuicReorderBudget::DEFAULT_HOLD_MS,
        },
        max_initial_datagrams: NumericSetting {
            min: QuicReorderBudget::MIN_INITIAL_DATAGRAMS,
            max: QuicReorderBudget::MAX_INITIAL_DATAGRAMS,
            default: QuicReorderBudget::DEFAULT_INITIAL_DATAGRAMS,
        },
        initial_order: true,
        inter_send_delay_ms: NumericSetting {
            min: QuicReorderBudget::MIN_INTER_SEND_DELAY_MS,
            max: QuicReorderBudget::MAX_INTER_SEND_DELAY_MS,
            default: None,
        },
    }
}

fn dtls_repeat() -> DtlsRepeatCapabilities {
    DtlsRepeatCapabilities {
        max_initial_datagrams: NumericSetting {
            min: DtlsRepeatBudget::MIN_INITIAL_DATAGRAMS,
            max: DtlsRepeatBudget::MAX_INITIAL_DATAGRAMS,
            default: DtlsRepeatBudget::DEFAULT_INITIAL_DATAGRAMS,
        },
        default_flight_window_ms: DtlsRepeatBudget::DEFAULT_FLIGHT_WINDOW_MS,
        repeat_after_cookie: true,
    }
}

fn tcp_write() -> TcpWriteCapabilities {
    TcpWriteCapabilities {
        max_boundaries: MAX_SPLIT_BOUNDARIES,
        inter_write_delay_ms: NumericSetting {
            min: u16::MIN,
            max: MAX_INTER_WRITE_DELAY_MS,
            default: u16::from(InterWriteDelay::default().at_boundary(0)),
        },
    }
}

fn http_host_case() -> HttpHostCaseCapabilities {
    HttpHostCaseCapabilities {
        move_host_space_to_user_agent: BooleanSetting { default: false },
        host_padding_bytes: NumericSetting {
            min: HttpHostPadding::MIN_BYTES,
            max: HttpHostPadding::MAX_BYTES,
            default: None,
        },
        host_trailing_dot: BooleanSetting { default: false },
        host_trailing_tab: BooleanSetting { default: false },
    }
}

fn tls_record_split() -> TlsRecordSplitCapabilities {
    TlsRecordSplitCapabilities {
        max_boundaries: MAX_SPLIT_BOUNDARIES,
        client_hello_chunk_bytes: NumericSetting {
            min: NonZeroU16::MIN.get(),
            max: TlsRecordPlan::MAX_CLIENT_HELLO_CHUNK_BYTES,
            default: None,
        },
    }
}

fn split_markers() -> SplitMarkerCapabilities {
    SplitMarkerCapabilities {
        names: HostnameSplitPoint::NAMED,
        max_offset_magnitude: NonZeroU16::MAX.get(),
        tls_extension_id: TlsExtensionIdCapability {
            prefix: TLS_EXTENSION_MARKER_PREFIX,
            min: u16::MIN,
            max: u16::MAX,
        },
        dns_label: DnsLabelCapability {
            prefixes: DnsLabelBoundary::PREFIXES,
            min: DnsLabelIndex::MIN,
            max: DnsLabelIndex::MAX,
        },
    }
}

fn anti_dpi() -> AntiDpiCapabilities {
    AntiDpiCapabilities {
        tcp: StrategyKind::TCP,
        udp: StrategyKind::UDP,
        protocol_maps: protocol_maps(),
        quic_repeat: QuicRepeatCapabilities::new(),
        quic_reorder: quic_reorder(),
        dtls_repeat: dtls_repeat(),
        one_shot_repeat: OneShotRepeatCapabilities::new(),
        repeat_hop_limit: DirectHopLimit::new(
            UDP_REPEAT_HOP_LIMIT_AVAILABLE,
            DirectUnavailableReason::RequiresLinuxOrWindowsBuild,
        ),
        tcp_inspection: TcpInspectionCapabilities::new(),
        tcp_write: tcp_write(),
        http_host_case: http_host_case(),
        tls_record_split: tls_record_split(),
        split_markers: split_markers(),
    }
}

fn udp_ipv4_option_padding_bytes() -> Ipv4OptionPaddingCapability {
    Ipv4OptionPaddingCapability {
        available: DIRECT_IP_OPTIONS_AVAILABLE,
        range: NumericSetting {
            min: Ipv4OptionPadding::MIN_BYTES,
            max: Ipv4OptionPadding::MAX_BYTES,
            default: None,
        },
        step: Ipv4OptionPadding::STEP_BYTES,
        reason: (!DIRECT_IP_OPTIONS_AVAILABLE)
            .then_some(DirectUnavailableReason::RequiresLinuxOrWindowsBuild),
    }
}

fn tcp_user_timeout_ms() -> TcpUserTimeoutCapability {
    TcpUserTimeoutCapability {
        available: DIRECT_TCP_OPTIONS_AVAILABLE,
        range: NumericSetting {
            min: TcpUserTimeout::MIN_MS,
            max: TcpUserTimeout::MAX_MS,
            default: None,
        },
        reason: (!DIRECT_TCP_OPTIONS_AVAILABLE)
            .then_some(DirectUnavailableReason::RequiresLinuxBuild),
    }
}

fn tcp_notsent_lowat_bytes() -> TcpNotsentLowatCapability {
    TcpNotsentLowatCapability {
        available: DIRECT_TCP_OPTIONS_AVAILABLE,
        range: NumericSetting {
            min: NonZeroU32::MIN.get(),
            max: NonZeroU32::MAX.get(),
            default: None,
        },
        reason: (!DIRECT_TCP_OPTIONS_AVAILABLE)
            .then_some(DirectUnavailableReason::RequiresLinuxBuild),
    }
}

fn ip_family() -> DirectIpFamilyCapability {
    DirectIpFamilyCapability {
        values: DirectIpFamily::VALUES.map(DirectIpFamily::as_str),
        default: None,
    }
}

fn direct() -> DirectCapabilities {
    let direct_hop_limit = DirectHopLimit::new(
        DIRECT_IP_OPTIONS_AVAILABLE,
        DirectUnavailableReason::RequiresLinuxOrWindowsBuild,
    );
    DirectCapabilities {
        max_segment_size: max_segment_size(),
        receive_window_clamp: receive_window_clamp(),
        udp_dont_fragment: DirectUdpOption::ip_fragmentation(),
        udp_allow_ipv4_fragmentation: DirectUdpOption::ip_fragmentation(),
        udp_ipv4_option_padding_bytes: udp_ipv4_option_padding_bytes(),
        udp_hop_limit: direct_hop_limit,
        udp_hop_limit_datagrams: hop_limit_datagrams(),
        tcp_hop_limit: direct_hop_limit,
        tcp_user_timeout_ms: tcp_user_timeout_ms(),
        tcp_notsent_lowat_bytes: tcp_notsent_lowat_bytes(),
        ip_family: ip_family(),
    }
}
fn hop_limit_datagrams() -> NumericSetting<u16, Option<u16>> {
    NumericSetting {
        min: NonZeroU16::MIN.get(),
        max: NonZeroU16::MAX.get(),
        default: None,
    }
}

fn http_get_body_prefix() -> HttpGetBodyPrefixCapabilities {
    HttpGetBodyPrefixCapabilities {
        min_bytes: 1,
        max_bytes: BODY_SAMPLE_LIMIT,
    }
}

fn http_get_range() -> HttpGetRangeCapabilities {
    HttpGetRangeCapabilities {
        min_bytes: 1,
        max_bytes: BODY_SAMPLE_LIMIT,
    }
}

fn manual_probe() -> ManualProbeCapabilities {
    ManualProbeCapabilities {
        transports: transports(),
        modes: ManualProbeMode::ALL,
        c_abi_schema_version: OUTBOUND_PROBE_C_ABI_AVAILABLE
            .then_some(OUTBOUND_PROBE_C_ABI_SCHEMA_VERSION),
        c_abi_modes: if OUTBOUND_PROBE_C_ABI_AVAILABLE {
            ManualProbeMode::ALL
        } else {
            &[]
        },
        http_get_body_prefix: http_get_body_prefix(),
        http_get_range: http_get_range(),
    }
}

fn transports() -> &'static [ManualProbeTransport] {
    &[
        ManualProbeTransport::Https,
        ManualProbeTransport::Http2,
        ManualProbeTransport::Http3,
        ManualProbeTransport::DiscordDiscovery,
        ManualProbeTransport::DiscordGateway,
    ]
}
fn max_segment_size() -> DirectTcpOption {
    DirectTcpOption::new(MAX_SEGMENT_SIZE_MIN_BYTES, MAX_SEGMENT_SIZE_MAX_BYTES)
}
fn receive_window_clamp() -> DirectTcpOption {
    DirectTcpOption::new(
        RECEIVE_WINDOW_CLAMP_MIN_BYTES,
        RECEIVE_WINDOW_CLAMP_MAX_BYTES,
    )
}
