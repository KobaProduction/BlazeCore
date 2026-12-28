//! Inline fixtures for factory tests that intentionally bypass semantic validation.
//! Named routing references still go through the real configuration compiler.

use super::lower::{self, rebind_record};
use super::resolved::*;
use super::types::{tun::TunRecord, xhttp::XhttpClientRecord};
use super::{
    ClientChain, ClientChainHop, ClientConfig, ClientProxyConfig, ConfigSelection,
    RuleActionConfig, RuleConfig, ServerProxyConfig,
};
use crate::option_util::{NoneOrSome, OneOrSome};
use serde::de::DeserializeOwned;
use std::collections::HashMap;

pub(crate) trait Inline: Sized {
    type Source: DeserializeOwned;
    fn inline(source: Self::Source) -> Self;
}

pub(crate) fn from_json<T: Inline>(value: serde_json::Value) -> Result<T, serde_json::Error> {
    serde_json::from_value(value).map(T::inline)
}

pub(crate) fn from_json_str<T: Inline>(value: &str) -> Result<T, serde_json::Error> {
    serde_json::from_str(value).map(T::inline)
}

/// Use an owned adapter for tests that validate TUN configuration on Windows.
pub(crate) fn tun_config_for_platform(mut config: serde_json::Value) -> serde_json::Value {
    if cfg!(windows) {
        let fields = config
            .as_object_mut()
            .expect("expected a TUN fixture object");
        fields.remove("device_fd");
        fields.entry("device_name").or_insert_with(|| "tun0".into());
        fields
            .entry("address")
            .or_insert_with(|| "192.0.2.1".into());
    }
    config
}

fn one<T, U>(value: OneOrSome<T>, mut f: impl FnMut(T) -> U) -> OneOrSome<U> {
    match value {
        OneOrSome::One(value) => OneOrSome::One(f(value)),
        OneOrSome::Some(values) => OneOrSome::Some(values.into_iter().map(f).collect()),
    }
}

fn rules(value: NoneOrSome<ConfigSelection<RuleConfig>>) -> NoneOrSome<ResolvedRuleConfig> {
    value.map(|rule| ResolvedRuleConfig::inline(rule.unwrap_config()))
}

impl Inline for ResolvedClientConfig {
    type Source = ClientConfig;
    fn inline(source: ClientConfig) -> Self {
        let carrier = match &source.protocol {
            ClientProxyConfig::Wireguard(config) => config
                .peer_client_chain
                .clone()
                .map(ResolvedClientChain::inline),
            _ => None,
        };
        super::lower::client(source, carrier)
    }
}

impl Inline for ResolvedClientProxyConfig {
    type Source = ClientProxyConfig;
    fn inline(protocol: Self::Source) -> Self {
        ResolvedClientConfig::inline(ClientConfig {
            protocol,
            ..ClientConfig::default()
        })
        .protocol
    }
}

impl Inline for ResolvedClientChain {
    type Source = ClientChain;
    fn inline(source: ClientChain) -> Self {
        Self {
            hops: one(source.hops, ResolvedClientHop::inline),
        }
    }
}

impl Inline for ResolvedClientHop {
    type Source = ClientChainHop;
    fn inline(source: ClientChainHop) -> Self {
        fn client(selection: ConfigSelection<ClientConfig>) -> ResolvedClientConfig {
            ResolvedClientConfig::inline(selection.unwrap_config())
        }
        match source {
            ClientChainHop::Single(selection) => Self::Single(client(selection)),
            ClientChainHop::Pool(pool) => super::composition::pool_choice(
                pool.into_vec()
                    .into_iter()
                    .map(|selection| ResolvedClientChain {
                        hops: OneOrSome::One(Self::Single(client(selection))),
                    })
                    .collect(),
            ),
        }
    }
}

impl Inline for ResolvedRuleConfig {
    type Source = RuleConfig;
    fn inline(source: RuleConfig) -> Self {
        assert!(
            source.criteria.anti_dpi_auto.is_none(),
            "anti_dpi_auto fixtures require configuration compilation"
        );
        Self {
            criteria: source.criteria.with_auto_profile(None),
            action: match source.action {
                RuleActionConfig::Block => ResolvedRuleActionConfig::Block,
                RuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains: client_chains.map(ResolvedClientChain::inline),
                },
            },
        }
    }
}

impl Inline for ResolvedDnsConfig {
    type Source = super::DnsConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            group: source.resolved_group().map(str::to_owned),
        }
    }
}

impl Inline for ResolvedServerProxyConfig {
    type Source = ServerProxyConfig;
    fn inline(source: Self::Source) -> Self {
        match source {
            ServerProxyConfig::SudokuMask(config) => Self::SudokuMask(inline_sudoku(config)),
            ServerProxyConfig::Wireguard(config) => inline_wireguard(*config),
            ServerProxyConfig::HttpRouter(config) => Self::HttpRouter(config),
            ServerProxyConfig::Xhttp(config) => {
                Self::Xhttp(Box::new(ResolvedXhttpServerConfig::inline(*config)))
            }
            source @ ServerProxyConfig::Tls { .. } => inline_tls(source),
            ServerProxyConfig::Websocket { targets } => Self::Websocket {
                targets: Box::new(one(*targets, ResolvedWebsocketServerConfig::inline)),
            },
            leaf => lower::server_leaf(leaf),
        }
    }
}

fn inline_tls(source: ServerProxyConfig) -> ResolvedServerProxyConfig {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        passthrough_targets,
        tls_buffer_size,
    } = source
    else {
        unreachable!("TLS variant only")
    };
    ResolvedServerProxyConfig::Tls {
        tls_targets: inline_targets::<ResolvedTlsServerConfig>(tls_targets),
        default_tls_target: default_tls_target
            .map(|config| Box::new(ResolvedTlsServerConfig::inline(*config))),
        shadowtls_targets: inline_targets::<ResolvedShadowTlsServerConfig>(shadowtls_targets),
        reality_targets: inline_targets::<ResolvedRealityServerConfig>(reality_targets),
        passthrough_targets,
        tls_buffer_size,
    }
}
fn inline_targets<T: Inline>(targets: HashMap<String, T::Source>) -> HashMap<String, T> {
    targets
        .into_iter()
        .map(|(name, config)| (name, T::inline(config)))
        .collect()
}
fn inline_sudoku(
    config: crate::sudoku_mask::SudokuMaskConfig<ServerProxyConfig>,
) -> crate::sudoku_mask::SudokuMaskConfig<ResolvedServerProxyConfig> {
    use crate::sudoku_mask::SudokuMaskConfig;
    let protocol = Box::new(ResolvedServerProxyConfig::inline(*config.protocol));
    rebind_record!(
        SudokuMaskConfig,
        config,
        { protocol },
        password,
        ascii,
        custom_table,
        custom_tables,
        padding_min,
        padding_max
    )
}
fn inline_wireguard(
    config: super::types::wireguard::WireguardServerConfig,
) -> ResolvedServerProxyConfig {
    let peer_client_chain = config.peer_client_chain.map(ResolvedClientChain::inline);
    ResolvedServerProxyConfig::Wireguard(Box::new(rebind_record!(
        ResolvedWireguardServerConfig,
        config,
        { peer_client_chain },
        traffic,
        backend,
        wireguard_name,
        private_key,
        addresses,
        peers,
        mtu,
        resource_limits,
        bind_interface,
        amnezia
    )))
}
impl Inline for ResolvedServerConfig {
    type Source = super::ServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            name: source.name,
            sniff: source.sniff,
            bind_location: source.bind_location,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            transport: source.transport,
            tcp_settings: source.tcp_settings,
            quic_settings: source.quic_settings,
            rules: rules(source.rules),
            dns: source.dns.map(ResolvedDnsConfig::inline),
        }
    }
}

impl Inline for ResolvedTunConfig {
    type Source = super::TunConfig;
    fn inline(source: Self::Source) -> Self {
        let packet_rules = rules(source.packet_rules);
        let rules = rules(source.rules);
        let dns = source.dns.map(ResolvedDnsConfig::inline);
        let settings = rebind_record!(TunRecord,source,{rules,packet_rules,dns},
            stack, icmp_probe, source_prefixes, raw_destinations,
            auto_route, auto_redirect, auto_dns, addresses, route_address, route_exclude_address,
            bootstrap_dns, linux, dns_hijack, name, sniff, segmentation_offload, resource_limits,
            packet_information, device_name, device_fd, address, netmask, destination, mtu,
            tcp_enabled, udp_enabled, icmp_enabled,
        );
        Self {
            packet_port: None,
            #[cfg(target_os = "linux")]
            linux_packet_bridge: false,
            #[cfg(windows)]
            windows_packet_bridge: None,
            settings,
        }
    }
}

impl Inline for ResolvedTlsServerConfig {
    type Source = super::TlsServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            certificate_source: source.certificate_source,
            certificate_binding: source.certificate_binding,
            key_exchange_groups: source.key_exchange_groups,
            allow_legacy_tls12_cbc: source.allow_legacy_tls12_cbc,
            cert: source.cert,
            key: source.key,
            alpn_protocols: source.alpn_protocols,
            client_ca_certs: source.client_ca_certs,
            client_fingerprints: source.client_fingerprints,
            vision: source.vision,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedWebsocketServerConfig {
    type Source = super::WebsocketServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            matching_path: source.matching_path,
            matching_headers: source.matching_headers,
            max_early_data: source.max_early_data,
            early_data_header_name: source.early_data_header_name,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            ping_type: source.ping_type,
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedShadowTlsServerConfig {
    type Source = super::ShadowTlsServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            password: source.password,
            handshake: match source.handshake {
                super::ShadowTlsServerHandshakeConfig::Local(local) => {
                    ResolvedShadowTlsServerHandshakeConfig::Local(local)
                }
                super::ShadowTlsServerHandshakeConfig::Remote(remote) => {
                    ResolvedShadowTlsServerHandshakeConfig::Remote(
                        ResolvedShadowTlsRemoteHandshake {
                            address: remote.address,
                            client_chain: one(remote.client_chain, ResolvedClientHop::inline),
                        },
                    )
                }
            },
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedRealityServerConfig {
    type Source = super::RealityServerConfig;
    fn inline(source: Self::Source) -> Self {
        Self {
            mldsa65_seed: source.mldsa65_seed,
            private_key: source.private_key,
            short_ids: source.short_ids,
            dest: source.dest,
            max_time_diff: source.max_time_diff,
            min_client_version: source.min_client_version,
            max_client_version: source.max_client_version,
            cipher_suites: source.cipher_suites,
            vision: source.vision,
            protocol: ResolvedServerProxyConfig::inline(source.protocol),
            dest_client_chain: source.dest_client_chain.map(ResolvedClientHop::inline),
            override_rules: rules(source.override_rules),
        }
    }
}

impl Inline for ResolvedXhttpClientConfig {
    type Source = super::xhttp::XhttpClientConfig;
    fn inline(source: Self::Source) -> Self {
        let protocol = Box::new(ResolvedClientProxyConfig::inline(*source.protocol));
        let download_settings = source
            .download_settings
            .map(|download| download.map_security(ResolvedClientProxyConfig::inline));
        let settings = rebind_record!(
            XhttpClientRecord, source, {protocol, download_settings},
            path, host, mode, http_version, session_id_placement, session_id_key, seq_placement,
            seq_key, uplink, padding, session_ids, x_padding_bytes, sc_max_each_post_bytes,
            sc_min_posts_interval_ms, no_grpc_header, download_idle_timeout_secs,
            packet_pipeline_depth, headers, limits, pool, xmux, quic_params,
        );
        Self {
            browser: Default::default(),
            settings,
        }
    }
}

impl Inline for ResolvedXhttpServerConfig {
    type Source = super::xhttp::XhttpServerConfig;
    fn inline(source: Self::Source) -> Self {
        let protocol = Box::new(ResolvedServerProxyConfig::inline(*source.protocol));
        rebind_record! {
            ResolvedXhttpServerConfig, source, {protocol},
            path, host, matching_headers, mode, http_version, session_id_placement, session_id_key,
            seq_placement, seq_key, uplink, padding, session_ids, x_padding_bytes, sc_max_each_post_bytes,
            sc_max_buffered_posts, sc_stream_up_server_secs, server_max_header_bytes, no_sse_header,
            h2_params, xmux, quic_params, limits,
        }
    }
}

impl Inline for ResolvedConfig {
    type Source = super::Config;
    fn inline(source: Self::Source) -> Self {
        match source {
            super::Config::Server(server) => Self::Server(ResolvedServerConfig::inline(server)),
            super::Config::TunServer(tun) => Self::TunServer(ResolvedTunConfig::inline(tun)),
            _ => panic!("inline runtime fixture requires a listener"),
        }
    }
}
impl Inline for Vec<ResolvedConfig> {
    type Source = Vec<super::Config>;
    fn inline(source: Self::Source) -> Self {
        source.into_iter().map(ResolvedConfig::inline).collect()
    }
}
impl Inline for Vec<ResolvedRuleConfig> {
    type Source = Vec<RuleConfig>;
    fn inline(source: Self::Source) -> Self {
        source.into_iter().map(ResolvedRuleConfig::inline).collect()
    }
}

pub(crate) fn client(source: ClientConfig) -> ResolvedClientConfig {
    ResolvedClientConfig::inline(source)
}
pub(crate) fn chain(source: ClientChain) -> ResolvedClientChain {
    ResolvedClientChain::inline(source)
}

impl Inline for NoneOrSome<ResolvedRuleConfig> {
    type Source = NoneOrSome<RuleConfig>;
    fn inline(source: Self::Source) -> Self {
        source.map(ResolvedRuleConfig::inline)
    }
}
