use super::*;
use crate::config::types::wireguard::{WireguardServerConfig, invalid};
use std::io::{self, Error, ErrorKind};
type Rules = NoneOrSome<ConfigSelection<RuleConfig>>;
type Listener = (ResolvedServerProxyConfig, NoneOrSome<ResolvedRuleConfig>);

pub(super) fn resolve_server_config(
    mut server_config: ServerConfig,
    bindings: &Bindings<'_>,
    workers: WorkerCount,
) -> io::Result<ResolvedServerConfig> {
    prepare(&mut server_config, bindings.pems, workers)?;
    let context = server_context(&server_config);
    let (protocol, rules) = resolve_protocol(
        server_config.protocol,
        server_config.rules,
        bindings,
        context,
    )?;
    Ok(ResolvedServerConfig {
        name: server_config.name,
        sniff: server_config.sniff,
        bind_location: server_config.bind_location,
        protocol,
        transport: server_config.transport,
        tcp_settings: server_config.tcp_settings,
        quic_settings: server_config.quic_settings,
        rules,
        dns: resolve_dns_binding(server_config.dns),
    })
}

fn server_context(server: &ServerConfig) -> ServerProtocolContext {
    if server.transport == Transport::Quic {
        ServerProtocolContext::Quic
    } else if server.transport == Transport::Tcp
        && matches!(server.bind_location, BindLocation::Address(_))
    {
        ServerProtocolContext::NetworkTcp
    } else {
        ServerProtocolContext::Stream
    }
}
fn prepare(
    server_config: &mut ServerConfig,
    pems: &NamedPems,
    workers: WorkerCount,
) -> io::Result<()> {
    crate::sudoku_mask::validate_server(&server_config.protocol, &server_config.transport)?;
    if let ServerProxyConfig::Wireguard(config) = &server_config.protocol {
        check_wireguard(server_config)?;
        return config
            .validate_device(&server_config.bind_location, server_config.rules.is_empty());
    }
    check_transport(server_config)?;
    if let Some(settings) = &mut server_config.quic_settings {
        prepare_quic(&server_config.protocol, settings, pems)?;
    }
    check_proxy_protocol(server_config)?;
    check_sockets(server_config, workers)
}

fn check_wireguard(server_config: &ServerConfig) -> io::Result<()> {
    if server_config.transport != Transport::Udp
        || server_config.tcp_settings.is_some()
        || server_config.quic_settings.is_some()
    {
        return Err(crate::config::types::wireguard::invalid(
            "WireGuard requires UDP transport without TCP/QUIC socket settings",
        ));
    }

    Ok(())
}

fn resolve_protocol(
    source: ServerProxyConfig,
    rules: Rules,
    bindings: &Bindings<'_>,
    context: ServerProtocolContext,
) -> io::Result<Listener> {
    if let ServerProxyConfig::Wireguard(mut config) = source {
        let peer = resolve_peer(config.peer_client_chain.take(), bindings)?;
        let rules = listener_rules(rules, bindings, true)?;
        return Ok((wireguard(*config, peer), rules));
    }
    let rules = listener_rules(rules, bindings, false)?;
    let protocol = resolve_server_proxy_config(source, bindings, context)?;
    Ok((protocol, rules))
}

fn resolve_peer(
    peer: Option<ClientChain>,
    bindings: &Bindings<'_>,
) -> io::Result<Option<ResolvedClientChain>> {
    let peer_client_chain = peer.map(|chain| bindings.compile(chain)).transpose()?;
    if let Some(chain) = &peer_client_chain
        && !crate::config::composition::supports_udp(&chain.hops)?
    {
        return Err(crate::config::types::wireguard::invalid(
            "WireGuard peer_client_chain does not support UDP",
        ));
    }

    Ok(peer_client_chain)
}

fn listener_rules(
    mut rules: Rules,
    bindings: &Bindings<'_>,
    explicit: bool,
) -> io::Result<NoneOrSome<ResolvedRuleConfig>> {
    ConfigSelection::replace_none_or_some_groups(&mut rules, bindings.rules)?;
    if rules.is_empty() {
        if explicit {
            return Err(invalid("WireGuard server requires nonempty explicit rules"));
        }
        rules = direct_allow_rule();
    }
    plan_ops::map_some(rules, &mut |rule| bindings.rule(rule.unwrap_config()))
}

fn wireguard(
    config: WireguardServerConfig,
    peer_client_chain: Option<ResolvedClientChain>,
) -> ResolvedServerProxyConfig {
    ResolvedServerProxyConfig::Wireguard(Box::new(ResolvedWireguardServerConfig {
        traffic: config.traffic,
        backend: config.backend,
        wireguard_name: config.wireguard_name,
        private_key: config.private_key,
        addresses: config.addresses,
        peers: config.peers,
        mtu: config.mtu,
        resource_limits: config.resource_limits,
        bind_interface: config.bind_interface,
        peer_client_chain,
        amnezia: config.amnezia,
    }))
}

fn check_transport(server_config: &ServerConfig) -> io::Result<()> {
    if matches!(server_config.bind_location, BindLocation::Internal { .. }) {
        check_internal(server_config)?;
    } else if server_config.bind_location.listener_target().is_absent() {
        return Err(crate::config::types::wireguard::invalid(
            "server requires an address or path",
        ));
    }
    crate::config::types::xhttp::validate_server_transport(
        &server_config.protocol,
        &server_config.transport,
    )?;

    check_alpn(server_config)?;
    if server_config.transport == Transport::Udp {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "UDP listener transport is not supported",
        ));
    }
    Ok(())
}

fn check_internal(server: &ServerConfig) -> io::Result<()> {
    if server.transport != Transport::Tcp
        || server.tcp_settings.is_some()
        || server.quic_settings.is_some()
    {
        return Err(invalid("internal inbounds cannot configure a listener"));
    }
    match &server.protocol {
        ServerProxyConfig::Tls { .. } => Ok(()),
        ServerProxyConfig::Xhttp(xhttp) if xhttp.h2_params.is_some() => Err(invalid(
            "internal XHTTP cannot override shared HTTP/2 connection settings",
        )),
        ServerProxyConfig::Xhttp(_) => Ok(()),
        _ => Err(invalid("internal inbounds require TLS or XHTTP")),
    }
}

fn check_alpn(server_config: &ServerConfig) -> io::Result<()> {
    if matches!(server_config.protocol, ServerProxyConfig::Xhttp(_))
        && server_config.transport == Transport::Quic
        && server_config.quic_settings.as_ref().is_some_and(|quic| {
            !quic.alpn_protocols.is_unspecified()
                && quic.alpn_protocols.clone().into_vec() != ["h3"]
        })
    {
        return Err(crate::config::types::xhttp::invalid(
            "QUIC XHTTP ALPN must be h3",
        ));
    }

    Ok(())
}

fn prepare_quic(
    protocol: &ServerProxyConfig,
    settings: &mut ServerQuicConfig,
    pems: &NamedPems,
) -> io::Result<()> {
    if let ServerProxyConfig::TuicV5 {
        zero_rtt_handshake, ..
    } = protocol
    {
        settings
            .key_exchange_groups
            .validate_zero_rtt(*zero_rtt_handshake)?;
    }
    embed_pem_from_map(&mut settings.cert, pems)?;
    embed_pem_from_map(&mut settings.key, pems)?;
    for cert in settings.client_ca_certs.iter_mut() {
        embed_pem_from_map(cert, pems)?;
    }
    validate_server_certificates(
        &settings.cert,
        &settings.key,
        &settings.client_ca_certs,
        settings.certificate_binding.as_ref(),
    )
}

fn check_proxy_protocol(server: &ServerConfig) -> io::Result<()> {
    if server
        .tcp_settings
        .as_ref()
        .is_some_and(|tcp| tcp.proxy_protocol.is_some())
        && !matches!(server.bind_location, BindLocation::Address(_))
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "PROXY protocol requires a TCP address",
        ));
    }
    Ok(())
}

fn check_sockets(server_config: &mut ServerConfig, workers: WorkerCount) -> io::Result<()> {
    if server_config.transport != Transport::Tcp && server_config.tcp_settings.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP transport is not selected but TCP settings specified",
        ));
    }

    quic_settings(server_config, workers)?;
    let listener_target = server_config.bind_location.listener_target();
    if listener_target.requires_tcp() && server_config.transport != Transport::Tcp {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unix domain socket support only available for TCP transport",
        ));
    }

    Ok(())
}

fn quic_settings(server: &mut ServerConfig, workers: WorkerCount) -> io::Result<()> {
    match (&server.transport, &mut server.quic_settings) {
        (Transport::Quic, Some(quic)) => {
            normalize_fingerprints(&mut quic.client_fingerprints, "Client")?;
            if quic.num_endpoints == 0 {
                quic.num_endpoints = workers.get();
            }
            Ok(())
        }
        (Transport::Quic, None) => Err(Error::new(
            ErrorKind::InvalidInput,
            "QUIC transport is selected but QUIC settings not specified",
        )),
        (_, Some(_)) => Err(Error::new(
            ErrorKind::InvalidInput,
            "QUIC transport is not selected but QUIC settings specified",
        )),
        (_, None) => Ok(()),
    }
}
