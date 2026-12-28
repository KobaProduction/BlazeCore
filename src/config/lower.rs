//! Structural lowering after source settings validation.

use super::resolved::*;
use super::types::{
    client::{TlsClientConfig, WebsocketClientConfig},
    wireguard::{WireguardClientConfig, WireguardClientRecord},
    xhttp::{XhttpClientConfig, XhttpClientRecord},
};
use super::{ClientConfig, ClientProxyConfig};
use crate::sudoku_mask::SudokuMaskConfig;
use ClientProxyConfig as Source;
use ResolvedClientProxyConfig as Proxy;

// Transfer unchanged fields between source and resolved records. The struct literal
// stays exhaustive so adding a new field requires a deliberate mapping.
macro_rules! rebind_record {
    ($record:ident, $source:ident, {$($resolved:ident),*}, $($field:ident),+ $(,)?) => {
        $record { $($resolved,)* $($field: $source.$field,)+ }
    };
}
pub(super) use rebind_record;

// Mirror named fields when the source and resolved enums share a record.
// Only a nested protocol needs conversion before it can move into the record.
macro_rules! rebind_variants {
    ($value:ident, $from:ident => $to:ident, [$other:pat];
        $($variant:ident { $($field:ident),+ $(; $inner:ident => $convert:ident)? }),+ $(,)?
    ) => {
        match $value {
            $($from::$variant { $($field,)+ $($inner,)? } => $to::$variant {
                $($field,)+ $($inner: $convert(*$inner),)?
            },)+
            $other => unreachable!("protocol handled before record conversion"),
        }
    };
}
pub(super) fn server_leaf(source: super::ServerProxyConfig) -> ResolvedServerProxyConfig {
    use super::ServerProxyConfig as Source;
    use ResolvedServerProxyConfig as Proxy;
    rebind_variants! {
        source, Source => Proxy,
        [Source::Wireguard(_) | Source::SudokuMask(_) | Source::Xhttp(_) | Source::HttpRouter(_)
        | Source::Websocket { .. } | Source::Tls { .. }];
        Http { username, password },
        Socks { username, password, udp_enabled },
        Shadowsocks { config, udp_enabled },
        Snell { cipher, password, udp_enabled },
        Vless { user_id, managed_users, decryption, _invalid_encryption, vision, encryption_limits, udp_enabled, fallback },
        Trojan { password, managed_users, shadowsocks },
        Vmess { cipher, user_id, managed_users, udp_enabled },
        Anytls { users, managed_users, padding_scheme, udp_enabled, fallback },
        PortForward { targets },
        Hysteria2 { password, managed_users, udp_enabled },
        TuicV5 { uuid, password, managed_users, zero_rtt_handshake },
        Mixed { username, password, udp_enabled },
        Naiveproxy { users, managed_users, padding, fallback, udp_enabled },
    }
}

pub(super) fn client(
    source: ClientConfig,
    carrier: Option<ResolvedClientChain>,
) -> ResolvedClientConfig {
    ResolvedClientConfig {
        name: source.name,
        control: source.control,
        target_strategy: source.target_strategy,
        bind_interface: source.bind_interface,
        address: source.address,
        protocol: client_protocol(source.protocol, carrier),
        transport: source.transport,
        tcp_settings: source.tcp_settings,
        quic_settings: source.quic_settings,
    }
}

fn client_protocol(source: Source, carrier: Option<ResolvedClientChain>) -> Proxy {
    match source {
        Source::Direct => direct(),
        Source::Hysteria2(config) => Proxy::Hysteria2(config),
        Source::Tuic(config) => Proxy::Tuic(config),
        Source::Wireguard(config) => wireguard(*config, carrier),
        Source::SudokuMask(config) => sudoku(config),
        Source::Tls(config) => tls(config),
        Source::Websocket(config) => websocket(config),
        Source::Xhttp(config) => xhttp(*config),
        Source::PortForward => Proxy::PortForward,
        record => client_record(record),
    }
}

fn client_record(source: Source) -> Proxy {
    rebind_variants! {
        source, Source => Proxy,
        [Source::Direct | Source::Hysteria2(_) | Source::Tuic(_) | Source::Wireguard(_)
        | Source::SudokuMask(_) | Source::Tls(_) | Source::Websocket(_) | Source::Xhttp(_)
        | Source::PortForward];
        Http { username, password, resolve_hostname, http_version },
        Socks { username, password, udp_mode },
        Shadowsocks { config, udp_enabled },
        Snell { config, udp_enabled },
        Vless { user_id, encryption, _invalid_decryption, vision, udp_enabled, h2mux },
        Trojan { password, shadowsocks, h2mux },
        Reality { fingerprint, mldsa65_verify, public_key, short_id, sni_hostname, cipher_suites, vision; protocol => inner },
        ShadowTls { password, sni_hostname; protocol => inner },
        Vmess { cipher, user_id, udp_enabled, h2mux },
        Anytls { password, udp_enabled, padding_scheme, idle_session_check_interval_secs, idle_session_timeout_secs, min_idle_session, disable_reuse },
        Naiveproxy { username, password, padding },
    }
}

fn inner(source: Source) -> Box<Proxy> {
    Box::new(client_protocol(source, None))
}

fn direct() -> Proxy {
    Proxy::Direct {
        max_segment_size: None,
        receive_window_clamp: None,
        udp_dont_fragment: false,
        udp_allow_ipv4_fragmentation: false,
        udp_ipv4_option_padding_bytes: None,
        udp_hop_limit: None,
        udp_hop_limit_datagrams: None,
        tcp_hop_limit: None,
        tcp_user_timeout_ms: None,
        tcp_notsent_lowat_bytes: None,
        ip_family: None,
    }
}

fn wireguard(
    config: WireguardClientConfig,
    peer_client_chain: Option<ResolvedClientChain>,
) -> Proxy {
    let settings = WireguardClientRecord {
        traffic: config.traffic,
        backend: config.backend,
        private_key: config.private_key,
        public_key: config.public_key,
        pre_shared_key: config.pre_shared_key,
        addresses: config.addresses,
        allowed_ips: config.allowed_ips,
        persistent_keepalive: config.persistent_keepalive,
        mtu: config.mtu,
        resource_limits: config.resource_limits,
        peer_client_chain,
        amnezia: config.amnezia,
    };
    Proxy::Wireguard(Box::new(ResolvedWireguardClientConfig {
        settings,
        endpoint_id: String::new(),
        connector: None,
    }))
}

fn sudoku(config: SudokuMaskConfig<Source>) -> Proxy {
    let protocol = inner(*config.protocol);
    Proxy::SudokuMask(rebind_record!(
        SudokuMaskConfig,
        config,
        { protocol },
        password,
        ascii,
        custom_table,
        custom_tables,
        padding_min,
        padding_max,
    ))
}

fn tls(config: TlsClientConfig) -> Proxy {
    let protocol = inner(*config.protocol);
    Proxy::Tls(rebind_record!(
        ResolvedTlsClientConfig,
        config,
        { protocol },
        fingerprint,
        key_exchange_groups,
        verify,
        server_fingerprints,
        sni_hostname,
        alpn_protocols,
        tls_buffer_size,
        key,
        cert,
        vision,
    ))
}

fn websocket(config: WebsocketClientConfig) -> Proxy {
    let protocol = inner(*config.protocol);
    Proxy::Websocket(rebind_record!(
        ResolvedWebsocketClientConfig,
        config,
        { protocol },
        matching_path,
        matching_headers,
        max_early_data,
        early_data_header_name,
        ping_type,
    ))
}

fn xhttp(config: XhttpClientConfig) -> Proxy {
    let protocol = inner(*config.protocol);
    let download_settings = config
        .download_settings
        .map(|download| download.map_security(|protocol| client_protocol(protocol, None)));
    let settings = rebind_record!(
        XhttpClientRecord, config, {protocol, download_settings},
        path, host, mode, http_version, session_id_placement, session_id_key, seq_placement,
        seq_key, uplink, padding, session_ids, x_padding_bytes, sc_max_each_post_bytes,
        sc_min_posts_interval_ms, no_grpc_header, download_idle_timeout_secs,
        packet_pipeline_depth, headers, limits, pool, xmux, quic_params,
    );
    Proxy::Xhttp(Box::new(ResolvedXhttpClientConfig {
        browser: Default::default(),
        settings,
    }))
}
