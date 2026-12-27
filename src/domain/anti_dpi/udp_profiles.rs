use super::{
    DatagramStrategy, DtlsRepeatBudget, OneShotRepeatBudget, ProtocolBranch, QuicReorderBudget,
    QuicRepeatBudget, RepeatCopies, UnmatchedProtocol,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct UdpBranches {
    pub quic: Option<ProtocolBranch<QuicUdpProfile>>,
    pub discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
    pub stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
    pub wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
    pub dtls: Option<ProtocolBranch<DtlsRepeatBudget>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpProfiles {
    Fixed(DatagramStrategy),
    ByProtocol(UdpProtocolProfiles),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicUdpProfile {
    Repeat(QuicRepeatBudget),
    Reorder(QuicReorderBudget),
}

impl From<QuicUdpProfile> for DatagramStrategy {
    fn from(value: QuicUdpProfile) -> Self {
        match value {
            QuicUdpProfile::Repeat(budget) => Self::QuicInitialRepeat(budget),
            QuicUdpProfile::Reorder(budget) => Self::QuicInitialReorder(budget),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpProtocolProfiles {
    quic: Option<ProtocolBranch<QuicUdpProfile>>,
    discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
    stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
    wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
    dtls: Option<ProtocolBranch<DtlsRepeatBudget>>,
    unmatched: UnmatchedProtocol,
}

impl UdpProtocolProfiles {
    pub fn new(
        quic: Option<QuicRepeatBudget>,
        discord: Option<RepeatCopies>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_branches(
            quic.map(ProtocolBranch::Profile),
            discord.map(ProtocolBranch::Profile),
            unmatched,
        )
    }

    pub fn with_branches(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<RepeatCopies>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_stun_branch(quic, discord, None, unmatched)
    }

    pub fn with_stun_branch(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<RepeatCopies>>,
        stun: Option<ProtocolBranch<RepeatCopies>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_budgets(
            quic,
            discord.map(|branch| branch.map(OneShotRepeatBudget::from)),
            stun.map(|branch| branch.map(OneShotRepeatBudget::from)),
            unmatched,
        )
    }

    pub fn with_budgets(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_wireguard_budget(quic, discord, stun, None, unmatched)
    }

    pub fn with_wireguard_budget(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        let branches = UdpBranches {
            quic: quic.map(|branch| branch.map(QuicUdpProfile::Repeat)),
            discord,
            stun,
            wireguard,
            dtls: None,
        };
        Self::with_quic_profile(branches, unmatched)
    }

    pub fn with_quic_profile(branches: UdpBranches, unmatched: UnmatchedProtocol) -> Option<Self> {
        let UdpBranches {
            quic,
            discord,
            stun,
            wireguard,
            dtls,
        } = branches;
        (matches!(quic, Some(ProtocolBranch::Profile(_)))
            || matches!(discord, Some(ProtocolBranch::Profile(_)))
            || matches!(stun, Some(ProtocolBranch::Profile(_)))
            || matches!(wireguard, Some(ProtocolBranch::Profile(_)))
            || matches!(dtls, Some(ProtocolBranch::Profile(_))))
        .then_some(Self {
            quic,
            discord,
            stun,
            wireguard,
            dtls,
            unmatched,
        })
    }

    pub fn quic(self) -> Option<DatagramStrategy> {
        self.quic_branch().and_then(ProtocolBranch::profile)
    }

    pub fn discord(self) -> Option<DatagramStrategy> {
        self.discord_branch().and_then(ProtocolBranch::profile)
    }

    pub fn stun(self) -> Option<DatagramStrategy> {
        self.stun_branch().and_then(ProtocolBranch::profile)
    }

    pub fn wireguard(self) -> Option<DatagramStrategy> {
        self.wireguard_branch().and_then(ProtocolBranch::profile)
    }

    pub fn dtls(self) -> Option<DatagramStrategy> {
        self.dtls_branch().and_then(ProtocolBranch::profile)
    }

    pub fn quic_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.quic.map(|branch| branch.map(DatagramStrategy::from))
    }

    pub fn discord_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.discord
            .map(|branch| branch.map(DatagramStrategy::DiscordDiscoveryRepeat))
    }

    pub fn stun_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.stun
            .map(|branch| branch.map(DatagramStrategy::StunBindingRepeat))
    }

    pub fn wireguard_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.wireguard
            .map(|branch| branch.map(DatagramStrategy::WireguardInitiationRepeat))
    }

    pub fn dtls_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.dtls
            .map(|branch| branch.map(DatagramStrategy::DtlsClientHelloRepeat))
    }

    pub fn unmatched(self) -> UnmatchedProtocol {
        self.unmatched
    }

    pub fn can_reject(self) -> bool {
        self.unmatched == UnmatchedProtocol::Reject
            || matches!(self.quic, Some(ProtocolBranch::Reject))
            || matches!(self.discord, Some(ProtocolBranch::Reject))
            || matches!(self.stun, Some(ProtocolBranch::Reject))
            || matches!(self.wireguard, Some(ProtocolBranch::Reject))
            || matches!(self.dtls, Some(ProtocolBranch::Reject))
    }
}
