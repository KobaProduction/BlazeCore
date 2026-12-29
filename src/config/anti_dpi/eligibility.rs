use super::*;
use crate::config::{
    ResolvedClientProxyConfig,
    composition::{clients, direct_only, invalid},
};

impl AntiDpiProfileRef {
    pub(in crate::config) fn validate_chains(
        &self,
        chains: &NoneOrSome<ResolvedClientChain>,
    ) -> io::Result<()> {
        if !chains.iter().all(|chain| direct_only(&chain.hops)) {
            return Err(invalid(
                "anti_dpi requires one Direct hop in every route alternative",
            ));
        }
        let strategies = self.strategies()?;
        check_socket_options(strategies, chains)?;
        check_writes(strategies, chains)
    }
}
type Chains = NoneOrSome<ResolvedClientChain>;
fn chain_clients(chains: &Chains) -> impl Iterator<Item = &crate::config::ResolvedClientConfig> {
    chains
        .iter()
        .flat_map(|chain| chain.hops.iter())
        .flat_map(clients)
}
fn check_socket_options(strategies: &ProfileStrategies, chains: &Chains) -> io::Result<()> {
    if !strategies.supports_tcp()
        && let Some(option) = chain_clients(chains).find_map(|client| tcp_option(&client.protocol))
    {
        return Err(invalid(format!(
            "{option} requires a TCP-capable anti_dpi binding"
        )));
    }
    if strategies.udp().is_none()
        && let Some(option) = chain_clients(chains).find_map(|client| udp_option(&client.protocol))
    {
        return Err(invalid(format!(
            "{option} requires a UDP-capable anti_dpi binding"
        )));
    }
    Ok(())
}
fn check_writes(strategies: &ProfileStrategies, chains: &Chains) -> io::Result<()> {
    if let Some(strategy) = write_strategy(strategies)
        && chain_clients(chains).any(|client| {
            client
                .tcp_settings
                .as_ref()
                .is_some_and(|tcp| !tcp.no_delay)
        })
    {
        return Err(invalid(format!(
            "{strategy} requires TCP_NODELAY on every route alternative"
        )));
    }
    Ok(())
}

impl AntiDpiProfileRef {
    pub(in crate::config) fn validate_transport(&self, predicate: &Predicate) -> io::Result<()> {
        let strategies = self.strategies()?;
        let tcp = predicate.may_match_network(Network::Tcp);
        let udp = predicate.may_match_network(Network::Udp);
        if !strategies.supports_tcp() && tcp && !udp {
            return Err(invalid(
                "anti_dpi UDP profile is incompatible with a TCP-only rule",
            ));
        } else if strategies.supports_tcp() && strategies.udp().is_none() && !tcp && udp {
            return Err(invalid(
                "anti_dpi TCP profile is incompatible with a UDP-only rule",
            ));
        }
        if let Some(message) = strict_protocol_error(strategies, predicate) {
            return Err(invalid(message));
        }
        Ok(())
    }
}
fn tcp_option(proxy: &ResolvedClientProxyConfig) -> Option<&'static str> {
    [
        (proxy.max_segment_size().is_some(), "max_segment_size"),
        (
            proxy.receive_window_clamp().is_some(),
            "receive_window_clamp",
        ),
        (proxy.tcp_hop_limit().is_some(), "tcp_hop_limit"),
        (proxy.tcp_user_timeout_ms().is_some(), "tcp_user_timeout_ms"),
        (
            proxy.tcp_notsent_lowat_bytes().is_some(),
            "tcp_notsent_lowat_bytes",
        ),
    ]
    .into_iter()
    .find_map(|(set, key)| set.then_some(key))
}
fn udp_option(proxy: &ResolvedClientProxyConfig) -> Option<&'static str> {
    [
        (proxy.udp_dont_fragment(), "udp_dont_fragment"),
        (proxy.udp_hop_limit().is_some(), "udp_hop_limit"),
        (
            proxy.udp_ipv4_option_padding_bytes().is_some(),
            "udp_ipv4_option_padding_bytes",
        ),
        (
            proxy.udp_allow_ipv4_fragmentation(),
            "udp_allow_ipv4_fragmentation",
        ),
    ]
    .into_iter()
    .find_map(|(set, key)| set.then_some(key))
}
fn write_strategy(strategies: &ProfileStrategies) -> Option<&'static str> {
    let plans = strategies.tcp_protocols().map_or_else(
        || [strategies.fixed(), None],
        |profiles| [profiles.tls, profiles.http],
    );
    plans
        .into_iter()
        .flatten()
        .copied()
        .find_map(write_strategy_kind)
}
fn strict_protocol_error(
    strategies: &ProfileStrategies,
    predicate: &Predicate,
) -> Option<&'static str> {
    let strict_tcp = strategies.can_reject_tcp();
    let udp = strategies.udp();
    let strict_udp = match udp {
        Some(UdpProfiles::ByProtocol(map)) if map.can_reject() => Some(map),
        _ => None,
    };
    if !strict_tcp && strict_udp.is_none() {
        return None;
    }

    let tcp = tcp_protocol_match(strategies, predicate);
    if tcp == ProtocolMatch::Accepted {
        return None;
    }
    strict_match_error(tcp, strict_tcp, udp_match(udp, strict_udp, predicate))
}
fn strict_match_error(
    tcp: ProtocolMatch,
    strict_tcp: bool,
    udp: ProtocolMatch,
) -> Option<&'static str> {
    match udp {
        ProtocolMatch::Accepted => return None,
        ProtocolMatch::Rejected => {
            return Some(
                "anti_dpi strict UDP protocol map rejects every possible match for this rule",
            );
        }
        ProtocolMatch::Unreachable => {}
    }
    (strict_tcp && tcp == ProtocolMatch::Rejected)
        .then_some("anti_dpi strict TCP protocol map rejects every possible match for this rule")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtocolMatch {
    Unreachable,
    Rejected,
    Accepted,
}
fn udp_match(
    udp: Option<UdpProfiles>,
    strict: Option<UdpProtocolProfiles>,
    predicate: &Predicate,
) -> ProtocolMatch {
    if let Some(map) = strict {
        return udp_protocol_match(map, predicate);
    }
    if udp.is_some() && predicate.may_match_network(Network::Udp) {
        ProtocolMatch::Accepted
    } else {
        ProtocolMatch::Unreachable
    }
}

fn classify(
    predicate: &Predicate,
    network: Network,
    classes: impl IntoIterator<Item = (Option<Protocol>, bool)>,
) -> ProtocolMatch {
    let mut result = ProtocolMatch::Unreachable;
    for (protocol, admitted) in classes {
        if !predicate.may_match_traffic(Traffic { network, protocol }) {
            continue;
        }
        if admitted {
            return ProtocolMatch::Accepted;
        }
        result = ProtocolMatch::Rejected;
    }
    result
}
fn tcp_protocol_match(strategies: &ProfileStrategies, predicate: &Predicate) -> ProtocolMatch {
    if !strategies.supports_tcp() {
        return ProtocolMatch::Unreachable;
    }
    // Both routing and TCP profile selection use the same StreamProbe classification.
    let classes = [
        (Some(Protocol::Tls), Some(TcpProtocol::Tls)),
        (Some(Protocol::Http), Some(TcpProtocol::Http)),
        (Some(Protocol::BitTorrent), None),
        (None, None),
    ];
    let decisions = classes.into_iter().map(|(protocol, profile)| {
        let accepted = !matches!(strategies.for_tcp(profile), TcpProfileDecision::Reject(_));
        (protocol, accepted)
    });
    classify(predicate, Network::Tcp, decisions)
}
fn udp_protocol_match(map: UdpProtocolProfiles, predicate: &Predicate) -> ProtocolMatch {
    // Classification during routing can time out before the selected profile
    // observes its first datagram, so an unclassified route can still be viable.
    if predicate.may_match_traffic(Traffic::UDP) {
        return ProtocolMatch::Accepted;
    }
    classify(predicate, Network::Udp, udp_classes(map))
}
fn udp_classes(map: UdpProtocolProfiles) -> [(Option<Protocol>, bool); 6] {
    let admit_unmatched = map.unmatched() == UnmatchedProtocol::Pass;
    let admitted = |branch: Option<ProtocolBranch<DatagramStrategy>>| {
        branch.map_or(admit_unmatched, |branch| {
            !matches!(branch, ProtocolBranch::Reject)
        })
    };
    [
        (Some(Protocol::Quic), admitted(map.quic_branch())),
        (Some(Protocol::Discord), admitted(map.discord_branch())),
        (Some(Protocol::Stun), admitted(map.stun_branch())),
        (Some(Protocol::Dtls), admitted(map.dtls_branch())),
        (Some(Protocol::Wireguard), admitted(map.wireguard_branch())),
        (Some(Protocol::Utp), admit_unmatched),
    ]
}
