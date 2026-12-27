use super::*;
#[derive(Default, PartialEq, Serialize)]
pub(super) struct DirectPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_segment_size: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive_window_clamp: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    udp_dont_fragment: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    udp_allow_ipv4_fragmentation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_ipv4_option_padding_bytes: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_hop_limit: Option<NonZeroU8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_hop_limit_datagrams: Option<NonZeroU16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_hop_limit: Option<NonZeroU8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_user_timeout_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_notsent_lowat_bytes: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_family: Option<&'static str>,
}

impl DirectPlan {
    pub(super) fn for_rule(rule: &ResolvedRuleConfig) -> Option<Self> {
        let protocol = single_direct(rule)?;
        let plan = Self {
            max_segment_size: protocol.max_segment_size(),
            receive_window_clamp: protocol.receive_window_clamp(),
            udp_dont_fragment: protocol.udp_dont_fragment(),
            udp_allow_ipv4_fragmentation: protocol.udp_allow_ipv4_fragmentation(),
            udp_ipv4_option_padding_bytes: protocol
                .udp_ipv4_option_padding_bytes()
                .map(|padding| padding.as_bytes()),
            udp_hop_limit: protocol.udp_hop_limit(),
            udp_hop_limit_datagrams: protocol.udp_hop_limit_datagrams(),
            tcp_hop_limit: protocol.tcp_hop_limit(),
            tcp_user_timeout_ms: protocol
                .tcp_user_timeout_ms()
                .map(|timeout| timeout.as_millis()),
            tcp_notsent_lowat_bytes: protocol.tcp_notsent_lowat_bytes(),
            ip_family: protocol.direct_ip_family().map(|family| family.as_str()),
        };
        (plan != Self::default()).then_some(plan)
    }
}
fn single_direct(rule: &ResolvedRuleConfig) -> Option<&crate::config::ResolvedClientProxyConfig> {
    let ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
        return None;
    };
    let chain = match client_chains {
        NoneOrSome::One(chain) => chain,
        NoneOrSome::Some(chains) => match chains.as_slice() {
            [chain] => chain,
            _ => return None,
        },
        _ => return None,
    };
    let hop = single_hop(&chain.hops)?;
    let HopPlan::Single(client) = hop else {
        return None;
    };
    client.protocol.is_direct().then_some(&client.protocol)
}
fn single_hop<T>(hops: &OneOrSome<T>) -> Option<&T> {
    match hops {
        OneOrSome::One(hop) => Some(hop),
        OneOrSome::Some(hops) => match hops.as_slice() {
            [hop] => Some(hop),
            _ => None,
        },
    }
}
#[derive(Default, Serialize)]
pub(super) struct AntiDpiPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_protocols: Option<TcpProtocolPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_protocols: Option<UdpProtocolPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_repeats: Option<UdpRepeatsPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_hold_ms: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_max_initial_datagrams: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_initial_order: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_reorder_inter_send_delay_ms: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_inspection_timeout_ms: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_inspection_max_bytes: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    tcp_reject_before_dial: bool,
}

#[derive(Serialize)]
struct TcpProtocolPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unmatched: Option<UnmatchedProtocolPlan>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ProtocolBranchPlan {
    Profile(&'static str),
    Action { action: BranchAction },
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum BranchAction {
    Pass,
    Reject,
}

impl ProtocolBranchPlan {
    const PASS: Self = Self::Action {
        action: BranchAction::Pass,
    };
    const REJECT: Self = Self::Action {
        action: BranchAction::Reject,
    };

    fn tcp(
        profile: Option<&Strategy>,
        protocol: TcpProtocol,
        pass: Option<TcpProtocol>,
        reject: Option<TcpProtocol>,
    ) -> Option<Self> {
        if pass == Some(protocol) {
            Some(Self::PASS)
        } else if reject == Some(protocol) {
            Some(Self::REJECT)
        } else {
            profile.copied().map(strategy_kind).map(Self::Profile)
        }
    }

    fn udp(branch: ProtocolBranch<DatagramStrategy>) -> Self {
        match branch {
            ProtocolBranch::Profile(strategy) => {
                Self::Profile(strategy_kind(Strategy::Datagram(strategy)))
            }
            ProtocolBranch::Pass => Self::PASS,
            ProtocolBranch::Reject => Self::REJECT,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum UnmatchedProtocolPlan {
    Reject,
}

impl UnmatchedProtocolPlan {
    fn for_policy(policy: UnmatchedProtocol) -> Option<Self> {
        (policy == UnmatchedProtocol::Reject).then_some(Self::Reject)
    }
}

#[derive(Serialize)]
struct UdpProtocolPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    quic: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discord: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dtls: Option<ProtocolBranchPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unmatched: Option<UnmatchedProtocolPlan>,
}

#[derive(Default, Serialize)]
pub(super) struct UdpRepeatsPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    quic: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discord: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard: Option<UdpRepeatParameters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dtls: Option<UdpRepeatParameters>,
}

impl UdpRepeatsPlan {
    pub(super) fn for_profiles(profiles: UdpProfiles) -> Option<Self> {
        let plan = match profiles {
            UdpProfiles::Fixed(strategy) => return Self::fixed(strategy),
            UdpProfiles::ByProtocol(protocols) => Self {
                quic: protocols
                    .quic()
                    .filter(|strategy| strategy.quic_repeat_budget().is_some())
                    .map(UdpRepeatParameters::for_strategy),
                discord: protocols.discord().map(UdpRepeatParameters::for_strategy),
                stun: protocols.stun().map(UdpRepeatParameters::for_strategy),
                wireguard: protocols.wireguard().map(UdpRepeatParameters::for_strategy),
                dtls: protocols.dtls().map(UdpRepeatParameters::for_strategy),
            },
        };
        (plan.quic.is_some()
            || plan.discord.is_some()
            || plan.stun.is_some()
            || plan.wireguard.is_some()
            || plan.dtls.is_some())
        .then_some(plan)
    }

    fn fixed(strategy: DatagramStrategy) -> Option<Self> {
        let parameters = || UdpRepeatParameters::for_strategy(strategy);
        let mut plan = Self::default();
        match strategy {
            DatagramStrategy::QuicInitialRepeat(_) => plan.quic = Some(parameters()),
            DatagramStrategy::QuicInitialReorder(_) => return None,
            DatagramStrategy::DiscordDiscoveryRepeat(_) => plan.discord = Some(parameters()),
            DatagramStrategy::StunBindingRepeat(_) => plan.stun = Some(parameters()),
            DatagramStrategy::WireguardInitiationRepeat(_) => plan.wireguard = Some(parameters()),
            DatagramStrategy::DtlsClientHelloRepeat(_) => plan.dtls = Some(parameters()),
            DatagramStrategy::UdpInitialRepeat(_) => {
                plan.quic = Some(parameters());
                plan.discord = Some(UdpRepeatParameters::legacy_discovery(strategy));
            }
        }
        Some(plan)
    }
}

#[derive(Serialize)]
struct UdpRepeatParameters {
    repeat_copies: u8,
    repeat_delay_ms: Option<u8>,
    repeat_window_ms: Option<u16>,
    max_repeat_payload_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repeat_hop_limit: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_initial_datagrams: Option<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    repeat_after_cookie: bool,
}

impl UdpRepeatParameters {
    fn for_strategy(strategy: DatagramStrategy) -> Self {
        let quic = strategy.quic_repeat_budget();
        let dtls = match strategy {
            DatagramStrategy::DtlsClientHelloRepeat(budget) => Some(budget),
            _ => None,
        };
        Self {
            repeat_copies: strategy.repeat_copies().get(),
            repeat_delay_ms: strategy.repeat_delay().map(RepeatDelay::as_millis),
            repeat_hop_limit: strategy.repeat_hop_limit().map(std::num::NonZeroU8::get),
            repeat_window_ms: Self::repeat_window(strategy),
            max_repeat_payload_bytes: Self::max_payload(strategy),
            max_initial_datagrams: quic.map(QuicRepeatBudget::max_initial_datagrams).or_else(
                || {
                    dtls.map(|budget| budget.max_initial_datagrams())
                        .filter(|&limit| limit > 1)
                },
            ),
            repeat_after_cookie: dtls.is_some_and(|budget| budget.repeat_after_cookie()),
        }
    }
    fn repeat_window(strategy: DatagramStrategy) -> Option<u16> {
        let quic = strategy.quic_repeat_budget();
        let one_shot = strategy.one_shot_budget();
        let dtls = match strategy {
            DatagramStrategy::DtlsClientHelloRepeat(budget) => Some(budget),
            _ => None,
        };
        quic.map(QuicRepeatBudget::repeat_window_ms)
            .or_else(|| dtls.and_then(|budget| budget.effective_window_ms()))
            .or_else(|| one_shot.and_then(OneShotRepeatBudget::effective_window_ms))
    }
    fn max_payload(strategy: DatagramStrategy) -> Option<u32> {
        let quic = strategy.quic_repeat_budget();
        let one_shot = strategy.one_shot_budget();
        quic.and_then(QuicRepeatBudget::max_repeat_payload_bytes)
            .or_else(|| one_shot.and_then(OneShotRepeatBudget::max_repeat_payload_bytes))
            .map(RepeatPayloadLimit::as_bytes)
    }
    fn legacy_discovery(strategy: DatagramStrategy) -> Self {
        let repeat_delay_ms = strategy.repeat_delay().map(RepeatDelay::as_millis);
        Self {
            repeat_copies: strategy.repeat_copies().get(),
            repeat_delay_ms,
            repeat_hop_limit: strategy.repeat_hop_limit().map(std::num::NonZeroU8::get),
            repeat_window_ms: repeat_delay_ms.map(|_| QuicRepeatBudget::MAX_REPEAT_WINDOW_MS),
            max_repeat_payload_bytes: None,
            max_initial_datagrams: None,
            repeat_after_cookie: false,
        }
    }
}

impl AntiDpiPlan {
    pub(super) fn for_rule(rule: &ResolvedRuleConfig) -> Option<Self> {
        let strategies = rule.criteria.anti_dpi.as_deref()?.strategies().ok()?;
        let mut plan = Self::tcp(strategies);
        plan.configure_udp(strategies.udp());
        Some(plan)
    }
    fn tcp(strategies: &blazecore_domain::anti_dpi::ProfileStrategies) -> Self {
        Self {
            tcp: strategies
                .fixed()
                .copied()
                .filter(|strategy| !strategy.is_udp())
                .map(strategy_kind),
            tcp_protocols: Self::tcp_branches(strategies),
            tcp_inspection_timeout_ms: strategies
                .configured_tcp_inspection_budget()
                .map(|budget| budget.as_millis()),
            tcp_inspection_max_bytes: strategies
                .configured_tcp_inspection_limit()
                .map(|limit| limit.as_bytes()),
            tcp_reject_before_dial: strategies.tcp_reject_before_dial(),
            ..Default::default()
        }
    }
    fn tcp_branches(
        strategies: &blazecore_domain::anti_dpi::ProfileStrategies,
    ) -> Option<TcpProtocolPlan> {
        let protocols = strategies.tcp_protocols()?;
        let branch = |profile, protocol| {
            ProtocolBranchPlan::tcp(
                profile,
                protocol,
                protocols.explicit_pass,
                protocols.explicit_reject,
            )
        };
        Some(TcpProtocolPlan {
            tls: branch(protocols.tls, TcpProtocol::Tls),
            http: branch(protocols.http, TcpProtocol::Http),
            unmatched: UnmatchedProtocolPlan::for_policy(protocols.unmatched),
        })
    }
    fn configure_udp(&mut self, profiles: Option<UdpProfiles>) {
        let Some(profiles) = profiles else {
            return;
        };
        self.udp_repeats = UdpRepeatsPlan::for_profiles(profiles);
        let strategy = match profiles {
            UdpProfiles::Fixed(strategy) => {
                self.udp = Some(strategy_kind(Strategy::Datagram(strategy)));
                Some(strategy)
            }
            UdpProfiles::ByProtocol(protocols) => {
                self.udp_protocols = Some(udp_protocols(protocols));
                protocols.quic()
            }
        };
        self.configure_quic(strategy);
    }
    fn configure_quic(&mut self, udp_strategy: Option<DatagramStrategy>) {
        let quic_reorder = match udp_strategy {
            Some(DatagramStrategy::QuicInitialReorder(budget)) => Some(budget),
            _ => None,
        };
        self.quic_reorder_hold_ms = quic_reorder.map(|budget| budget.hold_ms());
        self.quic_reorder_max_initial_datagrams =
            quic_reorder.map(|budget| budget.max_initial_datagrams());
        self.quic_reorder_initial_order = quic_reorder
            .as_ref()
            .and_then(QuicReorderBudget::initial_order)
            .map(<[u8]>::to_vec);
        self.quic_reorder_inter_send_delay_ms =
            quic_reorder.and_then(QuicReorderBudget::inter_send_delay_ms);
        self.max_repeat_payload_bytes = udp_strategy
            .and_then(DatagramStrategy::quic_repeat_budget)
            .and_then(|budget| budget.max_repeat_payload_bytes())
            .map(|limit| limit.as_bytes());
    }
}

fn udp_protocols(protocols: blazecore_domain::anti_dpi::UdpProtocolProfiles) -> UdpProtocolPlan {
    UdpProtocolPlan {
        quic: protocols.quic_branch().map(ProtocolBranchPlan::udp),
        discord: protocols.discord_branch().map(ProtocolBranchPlan::udp),
        stun: protocols.stun_branch().map(ProtocolBranchPlan::udp),
        wireguard: protocols.wireguard_branch().map(ProtocolBranchPlan::udp),
        dtls: protocols.dtls_branch().map(ProtocolBranchPlan::udp),
        unmatched: UnmatchedProtocolPlan::for_policy(protocols.unmatched()),
    }
}
