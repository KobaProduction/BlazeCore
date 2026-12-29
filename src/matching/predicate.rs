use core::net::IpAddr;
use std::sync::Arc;

use crate::Outcome;
use crate::ip::IpRanges;
use crate::names::{DomainKind, Names};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Stun,
    Dtls,
    Quic,
    Tls,
    Http,
    Wireguard,
    Discord,
    BitTorrent,
    Utp,
}

impl Protocol {
    // Preserve the concrete transport label in flow metadata while one rule
    // can match both BitTorrent handshakes.
    pub(crate) fn rule_mask(self) -> u16 {
        let bit = 1 << self as u8;
        if self == Self::BitTorrent {
            bit | (1 << Self::Utp as u8)
        } else {
            bit
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stun => "stun",
            Self::Dtls => "dtls",
            Self::Quic => "quic",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Wireguard => "wireguard",
            Self::Discord => "discord",
            Self::BitTorrent => "bittorrent",
            Self::Utp => "utp",
        }
    }
}

const TCP_PROTOCOLS: u16 =
    (1 << Protocol::Tls as u8) | (1 << Protocol::Http as u8) | (1 << Protocol::BitTorrent as u8);
const UDP_PROTOCOLS: u16 = (1 << Protocol::Stun as u8)
    | (1 << Protocol::Dtls as u8)
    | (1 << Protocol::Quic as u8)
    | (1 << Protocol::Wireguard as u8)
    | (1 << Protocol::Discord as u8)
    | (1 << Protocol::Utp as u8);

#[derive(Clone, Copy, Debug)]
pub struct Traffic {
    pub network: Network,
    pub protocol: Option<Protocol>,
}

impl Traffic {
    pub const TCP: Self = Self {
        network: Network::Tcp,
        protocol: None,
    };
    pub const UDP: Self = Self {
        network: Network::Udp,
        protocol: None,
    };
}

#[derive(Clone, Copy)]
enum TrafficProjection {
    Network(Network),
    Classified(Traffic),
}

impl TrafficProjection {
    fn network(self) -> Network {
        match self {
            Self::Network(network) => network,
            Self::Classified(traffic) => traffic.network,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Dependencies {
    pub hostname: bool,
    pub ip: bool,
    pub network: bool,
    pub protocol: bool,
    pub tcp_protocol: bool,
    pub udp_protocol: bool,
}

#[derive(Debug)]
pub struct Predicate {
    pub dependencies: Dependencies,
    pub(crate) kind: Kind,
    pub(crate) evaluation_work: usize,
}

#[derive(Debug)]
pub(crate) enum Kind {
    Constant(bool),
    Domains(Names, DomainKind),
    Keywords(aho_corasick::AhoCorasick),
    Regex(regex_automata::meta::Regex),
    Ips(IpRanges, bool),
    Ports(Box<[(u16, u16)]>),
    Networks(u16),
    Protocols(u16),
    ByPort(Box<[PortCase]>),
    Any(Box<[Arc<Predicate>]>),
    All(Box<[Arc<Predicate>]>),
    Not(Arc<Predicate>),
}

impl Kind {
    fn retained_bytes(&self) -> usize {
        match self {
            Kind::Domains(names, _) => names.retained_bytes(),
            Kind::Keywords(matcher) => matcher.memory_usage(),
            Kind::Regex(matcher) => matcher.memory_usage(),
            Kind::Ips(ranges, _) => ranges.v4.capacity() * 8 + ranges.v6.capacity() * 32,
            Kind::Ports(ports) => ports.len() * 4,
            _ => self.child_bytes(),
        }
    }
    fn child_bytes(&self) -> usize {
        match self {
            Kind::ByPort(children) => children.iter().map(|(_, p)| p.retained_bytes() + 16).sum(),
            Kind::Any(children) | Kind::All(children) => {
                children.iter().map(|p| p.retained_bytes() + 8).sum()
            }
            Kind::Not(p) => p.retained_bytes(),
            _ => 0,
        }
    }

    fn evaluation_work(&self) -> usize {
        // Count repeated references, not unique allocations: matching traverses the DAG.
        match self {
            Kind::Any(ps) | Kind::All(ps) => ps
                .iter()
                .fold(1usize, |work, p| work.saturating_add(p.evaluation_work)),
            Kind::ByPort(ps) => ps.iter().fold(1usize, |work, (_, p)| {
                work.saturating_add(p.evaluation_work)
            }),
            Kind::Not(p) => p.evaluation_work.saturating_add(1),
            _ => 1,
        }
    }

    fn dependencies(&self) -> Dependencies {
        match self {
            Self::Not(p) => p.dependencies,
            Self::Any(ps) | Self::All(ps) => Predicate::union(ps.iter().map(|p| p.dependencies)),
            Self::ByPort(ps) => Predicate::union(ps.iter().map(|(_, p)| p.dependencies)),
            _ => self.leaf_dependencies(),
        }
    }

    fn leaf_dependencies(&self) -> Dependencies {
        let protocols = match self {
            Self::Protocols(mask) => *mask,
            _ => 0,
        };
        Dependencies {
            hostname: matches!(
                self,
                Self::Domains(..) | Self::Keywords(..) | Self::Regex(..)
            ),
            ip: matches!(self, Self::Ips(..)),
            network: matches!(self, Self::Networks(_)),
            protocol: matches!(self, Self::Protocols(_)),
            tcp_protocol: protocols & TCP_PROTOCOLS != 0,
            udp_protocol: protocols & UDP_PROTOCOLS != 0,
        }
    }
}

fn outcome(matched: bool) -> Outcome {
    if matched {
        Outcome::Match
    } else {
        Outcome::Miss
    }
}

impl TrafficProjection {
    fn project(self, kind: &Kind) -> Outcome {
        match kind {
            Kind::Constant(value) => outcome(*value),
            Kind::Networks(values) => outcome(values & (1 << self.network() as u8) != 0),
            Kind::Protocols(values) => self.protocols(*values),
            _ => Outcome::Unknown { may_resolve: false },
        }
    }

    fn protocols(self, mask: u16) -> Outcome {
        let possible = match self {
            Self::Network(Network::Tcp) => TCP_PROTOCOLS,
            Self::Network(Network::Udp) => UDP_PROTOCOLS,
            Self::Classified(traffic) => {
                return outcome(traffic.protocol.is_some_and(|p| mask & (1 << p as u8) != 0));
            }
        };
        if possible & mask == 0 {
            Outcome::Miss
        } else {
            Outcome::Unknown { may_resolve: false }
        }
    }
}

struct Destination<'a> {
    name: Option<&'a str>,
    ips: &'a [IpAddr],
    port: u16,
    traffic: Option<Traffic>,
}

type PortCase = (u16, Arc<Predicate>);

impl Destination<'_> {
    fn evaluate(&self, predicate: &Predicate) -> Outcome {
        let evaluate = |p: &Arc<Predicate>| self.evaluate(p);
        match &predicate.kind {
            Kind::Any(children) => Outcome::any(children.iter().map(evaluate)),
            Kind::All(children) => Outcome::all(children.iter().map(evaluate)),
            Kind::Not(p) => evaluate(p).negate(),
            Kind::ByPort(cases) => self.by_port(cases),
            _ => self.leaf(&predicate.kind),
        }
    }

    fn by_port(&self, cases: &[PortCase]) -> Outcome {
        let unrestricted = cases.first().filter(|(p, _)| *p == 0);
        let selected = cases
            .binary_search_by_key(&self.port, |(p, _)| *p)
            .ok()
            .map(|i| &cases[i])
            .filter(|(p, _)| *p != 0);
        Outcome::any(
            unrestricted
                .into_iter()
                .chain(selected)
                .map(|(_, p)| self.evaluate(p)),
        )
    }

    fn leaf(&self, kind: &Kind) -> Outcome {
        match kind {
            Kind::Ips(_, no_resolve) if self.ips.is_empty() => Outcome::Unknown {
                may_resolve: !no_resolve,
            },
            Kind::Ips(ranges, _) => outcome(self.ips.iter().any(|ip| ranges.contains(*ip))),
            Kind::Ports(ports) => outcome(contains_sorted(ports, self.port)),
            Kind::Constant(value) => outcome(*value),
            Kind::Networks(_) | Kind::Protocols(_) => self.traffic.map_or(Outcome::Miss, |t| {
                TrafficProjection::Classified(t).project(kind)
            }),
            _ => outcome(self.name.is_some_and(|name| matches_name(kind, name))),
        }
    }
}

mod dns;

fn matches_name(kind: &Kind, name: &str) -> bool {
    match kind {
        Kind::Domains(names, domain_kind) => names.matches(name, *domain_kind),
        Kind::Keywords(keywords) => keywords.is_match(name),
        Kind::Regex(regex) => regex.is_match(name.as_bytes()),
        _ => unreachable!("only name predicates reach the hostname evaluator"),
    }
}

impl Predicate {
    pub fn evaluation_work(&self) -> usize {
        self.evaluation_work
    }

    pub fn is_constant_false(&self) -> bool {
        matches!(self.kind, Kind::Constant(false))
    }

    pub fn supports_address_only(&self) -> bool {
        match &self.kind {
            Kind::Constant(_) | Kind::Ips(..) => true,
            Kind::Any(children) | Kind::All(children) => children
                .iter()
                .all(|predicate| predicate.supports_address_only()),
            Kind::Not(predicate) => predicate.supports_address_only(),
            _ => false,
        }
    }

    pub fn retained_bytes(&self) -> usize {
        core::mem::size_of::<Self>() + 32 + self.kind.retained_bytes()
    }

    pub fn any(children: Vec<Arc<Self>>) -> Arc<Self> {
        if children.len() == 1 {
            return children.into_iter().next().unwrap();
        }
        Self::new(Kind::Any(children.into()))
    }

    pub fn has_no_resolve_ip(&self) -> bool {
        match &self.kind {
            Kind::Ips(_, no_resolve) => *no_resolve,
            Kind::Any(ps) | Kind::All(ps) => ps.iter().any(|p| p.has_no_resolve_ip()),
            Kind::ByPort(ps) => ps.iter().any(|(_, p)| p.has_no_resolve_ip()),
            Kind::Not(p) => p.has_no_resolve_ip(),
            _ => false,
        }
    }
    pub(crate) fn new(kind: Kind) -> Arc<Self> {
        Arc::new(Self {
            dependencies: kind.dependencies(),
            evaluation_work: kind.evaluation_work(),
            kind,
        })
    }

    fn union(values: impl Iterator<Item = Dependencies>) -> Dependencies {
        values.fold(Dependencies::default(), |a, b| Dependencies {
            hostname: a.hostname || b.hostname,
            ip: a.ip || b.ip,
            network: a.network || b.network,
            protocol: a.protocol || b.protocol,
            tcp_protocol: a.tcp_protocol || b.tcp_protocol,
            udp_protocol: a.udp_protocol || b.udp_protocol,
        })
    }

    pub fn any_destination() -> Arc<Self> {
        Self::new(Kind::Constant(true))
    }

    pub fn evaluate(&self, name: Option<&str>, ip: Option<IpAddr>, port: u16) -> Outcome {
        self.evaluate_with_traffic(name, ip, port, None)
    }

    /// False only when the predicate cannot match a possible classification on this network.
    pub fn may_match_network(&self, network: Network) -> bool {
        self.traffic_outcome(TrafficProjection::Network(network)) != Outcome::Miss
    }

    /// False only when the predicate cannot match this classification for any destination.
    pub fn may_match_traffic(&self, traffic: Traffic) -> bool {
        self.traffic_outcome(TrafficProjection::Classified(traffic)) != Outcome::Miss
    }

    fn traffic_outcome(&self, traffic: TrafficProjection) -> Outcome {
        let evaluate = |p: &Arc<Predicate>| p.traffic_outcome(traffic);
        match &self.kind {
            Kind::Any(children) => Outcome::any(children.iter().map(evaluate)),
            Kind::All(children) => Outcome::all(children.iter().map(evaluate)),
            Kind::Not(predicate) => evaluate(predicate).negate(),
            _ => traffic.project(&self.kind),
        }
    }

    pub fn evaluate_with_traffic(
        &self,
        name: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        traffic: Option<Traffic>,
    ) -> Outcome {
        self.evaluate_addresses(name, ip.as_slice(), port, traffic)
    }

    pub fn evaluate_addresses(
        &self,
        name: Option<&str>,
        ips: &[IpAddr],
        port: u16,
        traffic: Option<Traffic>,
    ) -> Outcome {
        Destination {
            name,
            ips,
            port,
            traffic,
        }
        .evaluate(self)
    }
}

pub(crate) fn contains_sorted<T: Ord>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|(start, _)| start <= &value);
    i.checked_sub(1).is_some_and(|i| value <= ranges[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_or_unclassified_tcp() -> Arc<Predicate> {
        let tls = Predicate::new(Kind::Protocols(1 << Protocol::Tls as u8));
        let http = Predicate::new(Kind::Protocols(1 << Protocol::Http as u8));
        let unclassified = Predicate::new(Kind::Not(Predicate::any(vec![tls.clone(), http])));
        let tcp = Predicate::new(Kind::Networks(1 << Network::Tcp as u8));
        Predicate::new(Kind::All(
            vec![tcp, Predicate::any(vec![tls, unclassified])].into(),
        ))
    }

    #[test]
    fn traffic_projection_matches_exact_protocol_and_absent_classifications() {
        let predicate = tls_or_unclassified_tcp();
        for (protocol, matches) in [
            (Some(Protocol::Tls), true),
            (Some(Protocol::Http), false),
            (None, true),
        ] {
            assert_eq!(
                predicate.may_match_traffic(Traffic {
                    network: Network::Tcp,
                    protocol
                }),
                matches
            );
        }
        assert!(!predicate.may_match_traffic(Traffic::UDP));
        assert!(predicate.may_match_network(Network::Tcp));
        assert!(!predicate.may_match_network(Network::Udp));
    }

    #[test]
    fn traffic_projection_preserves_unknown_destination_and_network_only_results() {
        let tls = Predicate::new(Kind::Protocols(1 << Protocol::Tls as u8));
        let not_tls = Predicate::new(Kind::Not(tls.clone()));
        let impossible = Predicate::new(Kind::All(vec![tls.clone(), not_tls].into()));
        assert!(impossible.may_match_network(Network::Tcp));
        for protocol in [Some(Protocol::Tls), Some(Protocol::Http), None] {
            assert!(!impossible.may_match_traffic(Traffic {
                network: Network::Tcp,
                protocol
            }));
        }

        let port = Predicate::new(Kind::Ports(vec![(443, 443)].into()));
        let by_port = Predicate::new(Kind::ByPort(vec![(443, tls)].into()));
        for kind in [port, by_port] {
            assert!(kind.may_match_traffic(Traffic::TCP));
            assert!(Predicate::new(Kind::Not(kind)).may_match_traffic(Traffic::TCP));
        }
    }

    #[test]
    fn range_lookup_handles_boundaries_and_gaps() {
        let ranges = [(0, 0), (80, 90), (u16::MAX, u16::MAX)];
        for port in [0, 80, 85, 90, u16::MAX] {
            assert!(contains_sorted(&ranges, port));
        }
        for port in [1, 79, 91, u16::MAX - 1] {
            assert!(!contains_sorted(&ranges, port));
        }
        assert!(!contains_sorted(&[], 0u16));
    }
}
