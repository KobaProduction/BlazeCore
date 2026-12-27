use super::{DatagramStrategy, Strategy, UdpProfiles, UdpProtocolProfiles};
use core::num::NonZeroU32;

/// Strategies bound to one route, optionally with a separate profile for UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileStrategies {
    required: bool,
    selected: Option<Strategy>,
    tcp: Option<TcpProtocolMap>,
    udp_override: Option<UdpProfiles>,
    tcp_inspection_budget: Option<TcpInspectionBudget>,
    tcp_inspection_limit: Option<TcpInspectionLimit>,
}

/// Maximum time spent waiting for a TCP prefix after a profile route is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionBudget(u16);

impl TcpInspectionBudget {
    pub const MIN_MS: u16 = 1;
    pub const MAX_MS: u16 = 300;

    pub fn from_millis(milliseconds: u16) -> Option<Self> {
        (Self::MIN_MS..=Self::MAX_MS)
            .contains(&milliseconds)
            .then_some(Self(milliseconds))
    }

    pub fn as_millis(self) -> u16 {
        self.0
    }

    pub fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.as_millis()))
    }
}

impl Default for TcpInspectionBudget {
    fn default() -> Self {
        Self(Self::MAX_MS)
    }
}

/// Maximum bytes visible to TCP protocol inspection after a profile route is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionLimit(NonZeroU32);

impl TcpInspectionLimit {
    pub const MIN_BYTES: u32 = NonZeroU32::MIN.get();
    pub const MAX_BYTES: u32 = 64 * 1024;

    pub fn from_bytes(bytes: u32) -> Option<Self> {
        NonZeroU32::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub const fn as_bytes(self) -> u32 {
        self.0.get()
    }
}

impl Default for TcpInspectionLimit {
    fn default() -> Self {
        Self(NonZeroU32::new(Self::MAX_BYTES).unwrap())
    }
}

/// Resolved limits for protocol inspection scoped to one selected TCP profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionSettings {
    pub timeout: TcpInspectionBudget,
    pub limit: TcpInspectionLimit,
    pub reject_before_dial: bool,
}

impl TcpInspectionSettings {
    pub const DEFAULT_REJECT_BEFORE_DIAL: bool = false;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProtocol {
    Tls,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmatchedProtocol {
    Pass,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolBranch<T> {
    Profile(T),
    Pass,
    Reject,
}

impl<T> ProtocolBranch<T> {
    pub(super) fn profile(self) -> Option<T> {
        match self {
            Self::Profile(profile) => Some(profile),
            Self::Pass | Self::Reject => None,
        }
    }

    pub(super) fn map<U>(self, resolve: impl FnOnce(T) -> U) -> ProtocolBranch<U> {
        match self {
            Self::Profile(profile) => ProtocolBranch::Profile(resolve(profile)),
            Self::Pass => ProtocolBranch::Pass,
            Self::Reject => ProtocolBranch::Reject,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpProtocolMap {
    // The primary strategy is stored inline in `ProfileStrategies::selected`.
    primary: TcpProtocol,
    secondary: Option<Box<Strategy>>,
    explicit_pass: Option<TcpProtocol>,
    explicit_reject: Option<TcpProtocol>,
    unmatched: UnmatchedProtocol,
    reject_before_dial: bool,
}

impl TcpProtocolMap {
    fn can_reject(&self) -> bool {
        self.unmatched == UnmatchedProtocol::Reject || self.explicit_reject.is_some()
    }
}

pub struct TcpProtocolProfiles<'a> {
    pub tls: Option<&'a Strategy>,
    pub http: Option<&'a Strategy>,
    pub explicit_pass: Option<TcpProtocol>,
    pub explicit_reject: Option<TcpProtocol>,
    pub unmatched: UnmatchedProtocol,
}

pub enum TcpProfileDecision<'a> {
    Apply(&'a Strategy),
    Pass,
    Reject(TcpRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRejectReason {
    Explicit(TcpProtocol),
    Unmatched,
}

impl TcpProtocolMap {
    fn select(
        tls: Option<ProtocolBranch<Strategy>>,
        http: Option<ProtocolBranch<Strategy>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<(Strategy, Self)> {
        let (explicit_pass, explicit_reject) = branch_actions(tls, http);
        let tls = tls.and_then(ProtocolBranch::profile);
        let http = http.and_then(ProtocolBranch::profile);
        if [tls, http].iter().flatten().any(Strategy::is_udp) {
            return None;
        }
        let (selected, primary, secondary) = primary_strategy(tls, http)?;
        let map = Self {
            primary,
            secondary,
            explicit_pass,
            explicit_reject,
            unmatched,
            reject_before_dial: TcpInspectionSettings::DEFAULT_REJECT_BEFORE_DIAL,
        };
        Some((selected, map))
    }
}

fn branch_actions(
    tls: Option<ProtocolBranch<Strategy>>,
    http: Option<ProtocolBranch<Strategy>>,
) -> (Option<TcpProtocol>, Option<TcpProtocol>) {
    let explicit_pass = match (tls, http) {
        (Some(ProtocolBranch::Pass), _) => Some(TcpProtocol::Tls),
        (_, Some(ProtocolBranch::Pass)) => Some(TcpProtocol::Http),
        _ => None,
    };
    let explicit_reject = match (tls, http) {
        (Some(ProtocolBranch::Reject), _) => Some(TcpProtocol::Tls),
        (_, Some(ProtocolBranch::Reject)) => Some(TcpProtocol::Http),
        _ => None,
    };
    (explicit_pass, explicit_reject)
}

type PrimaryStrategy = (Strategy, TcpProtocol, Option<Box<Strategy>>);

fn primary_strategy(tls: Option<Strategy>, http: Option<Strategy>) -> Option<PrimaryStrategy> {
    Some(match tls {
        Some(tls) => (tls, TcpProtocol::Tls, http.map(Box::new)),
        None => (http?, TcpProtocol::Http, None),
    })
}

impl ProfileStrategies {
    pub fn single(strategy: Strategy) -> Self {
        Self {
            selected: Some(strategy),
            tcp: None,
            udp_override: None,
            tcp_inspection_budget: None,
            required: false,
            tcp_inspection_limit: None,
        }
    }

    pub fn tcp_and_udp(tcp: Strategy, udp: DatagramStrategy) -> Option<Self> {
        (!tcp.is_udp()).then_some(Self {
            selected: Some(tcp),
            tcp: None,
            udp_override: Some(UdpProfiles::Fixed(udp)),
            tcp_inspection_budget: None,
            required: false,
            tcp_inspection_limit: None,
        })
    }

    pub fn tcp_by_protocol(
        tls: Option<Strategy>,
        http: Option<Strategy>,
        udp: Option<DatagramStrategy>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::tcp_by_protocol_branches(
            tls.map(ProtocolBranch::Profile),
            http.map(ProtocolBranch::Profile),
            udp,
            unmatched,
        )
    }

    pub fn tcp_by_protocol_branches(
        tls: Option<ProtocolBranch<Strategy>>,
        http: Option<ProtocolBranch<Strategy>>,
        udp: Option<DatagramStrategy>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        let (selected, map) = TcpProtocolMap::select(tls, http, unmatched)?;
        Some(Self {
            tcp: Some(map),
            udp_override: udp.map(UdpProfiles::Fixed),
            ..Self::single(selected)
        })
    }

    pub fn udp_by_protocol(tcp: Option<Self>, udp: UdpProtocolProfiles) -> Option<Self> {
        let mut profiles = tcp.unwrap_or(Self {
            selected: None,
            tcp: None,
            udp_override: None,
            tcp_inspection_budget: None,
            required: false,
            tcp_inspection_limit: None,
        });
        if profiles.udp().is_some() {
            return None;
        }
        profiles.udp_override = Some(UdpProfiles::ByProtocol(udp));
        Some(profiles)
    }

    pub fn supports_tcp(&self) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|strategy| !strategy.is_udp())
    }

    pub fn require_processing(&mut self) {
        self.required = true;
    }

    pub fn is_required(&self) -> bool {
        self.required
    }

    pub fn needs_tcp_inspection(&self) -> bool {
        self.required
            || self.tcp.is_some()
            || self
                .fixed()
                .is_some_and(|strategy| strategy.needs_tcp_inspection())
    }

    pub fn set_tcp_inspection_budget(&mut self, budget: TcpInspectionBudget) -> bool {
        if !self.needs_tcp_inspection() {
            return false;
        }
        self.tcp_inspection_budget = Some(budget);
        true
    }

    pub fn configured_tcp_inspection_budget(&self) -> Option<TcpInspectionBudget> {
        self.tcp_inspection_budget
    }

    pub fn set_tcp_inspection_limit(&mut self, limit: TcpInspectionLimit) -> bool {
        if !self.needs_tcp_inspection() {
            return false;
        }
        self.tcp_inspection_limit = Some(limit);
        true
    }

    pub fn configured_tcp_inspection_limit(&self) -> Option<TcpInspectionLimit> {
        self.tcp_inspection_limit
    }

    pub fn tcp_inspection_settings(&self) -> Option<TcpInspectionSettings> {
        self.needs_tcp_inspection().then(|| TcpInspectionSettings {
            timeout: self.tcp_inspection_budget.unwrap_or_default(),
            limit: self.tcp_inspection_limit.unwrap_or_default(),
            reject_before_dial: self.required || self.tcp_reject_before_dial(),
        })
    }

    pub fn can_reject_tcp(&self) -> bool {
        self.tcp.as_ref().is_some_and(TcpProtocolMap::can_reject)
    }

    pub fn set_tcp_reject_before_dial(&mut self) -> bool {
        let Some(map) = self.tcp.as_mut().filter(|map| map.can_reject()) else {
            return false;
        };
        map.reject_before_dial = true;
        true
    }

    pub fn tcp_reject_before_dial(&self) -> bool {
        self.tcp.as_ref().is_some_and(|map| map.reject_before_dial)
    }

    pub fn fixed(&self) -> Option<&Strategy> {
        self.tcp
            .is_none()
            .then_some(self.selected.as_ref())
            .flatten()
    }

    pub fn tcp_protocols(&self) -> Option<TcpProtocolProfiles<'_>> {
        let map = self.tcp.as_ref()?;
        let selected = self.selected.as_ref()?;
        let (tls, http) = match map.primary {
            TcpProtocol::Tls => (Some(selected), map.secondary.as_deref()),
            TcpProtocol::Http => (None, Some(selected)),
        };
        Some(TcpProtocolProfiles {
            tls,
            http,
            explicit_pass: map.explicit_pass,
            explicit_reject: map.explicit_reject,
            unmatched: map.unmatched,
        })
    }

    pub fn for_tcp(&self, protocol: Option<TcpProtocol>) -> TcpProfileDecision<'_> {
        let Some(profiles) = self.tcp_protocols() else {
            return self
                .fixed()
                .filter(|strategy| !strategy.is_udp())
                .map_or(TcpProfileDecision::Pass, TcpProfileDecision::Apply);
        };
        profiles.decide(protocol)
    }

    pub fn udp(&self) -> Option<UdpProfiles> {
        self.udp_override.or_else(|| {
            self.fixed()
                .and_then(Strategy::datagram)
                .map(UdpProfiles::Fixed)
        })
    }
}

impl<'a> TcpProtocolProfiles<'a> {
    fn decide(self, protocol: Option<TcpProtocol>) -> TcpProfileDecision<'a> {
        if protocol.is_some() && protocol == self.explicit_pass {
            return TcpProfileDecision::Pass;
        }
        if let Some(rejected) = self.explicit_reject
            && protocol == Some(rejected)
        {
            return TcpProfileDecision::Reject(TcpRejectReason::Explicit(rejected));
        }
        self.select_profile(protocol)
    }

    fn select_profile(self, protocol: Option<TcpProtocol>) -> TcpProfileDecision<'a> {
        let selected = match protocol {
            Some(TcpProtocol::Tls) => self.tls,
            Some(TcpProtocol::Http) => self.http,
            None => None,
        };
        match (selected, self.unmatched) {
            (Some(strategy), _) => TcpProfileDecision::Apply(strategy),
            (None, UnmatchedProtocol::Pass) => TcpProfileDecision::Pass,
            (None, UnmatchedProtocol::Reject) => {
                TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
            }
        }
    }
}
