use super::*;

#[derive(Debug)]
pub(super) struct Inspection {
    has_hostname_rules: bool,
    has_udp_protocol_rules: bool,
    auto_quic_targets: AutoQuicTargets,
    has_tcp_protocol_rules: bool,
    has_tcp_inspection_profiles: bool,
    has_rejecting_udp_profiles: bool,
}
impl Inspection {
    pub(super) fn new(rules: &[ConnectRule]) -> Self {
        Self {
            has_hostname_rules: rules.iter().any(|r| r.predicate.dependencies.hostname),
            has_udp_protocol_rules: rules.iter().any(|r| r.predicate.dependencies.udp_protocol),
            has_tcp_protocol_rules: rules.iter().any(|r| r.predicate.dependencies.tcp_protocol),
            has_tcp_inspection_profiles: rules
                .iter()
                .any(ConnectRule::profile_needs_tcp_inspection),
            has_rejecting_udp_profiles: rules.iter().any(ConnectRule::can_reject_buffered_udp),
            auto_quic_targets: AutoQuicTargets::new(rules),
        }
    }
}
impl ConnectRule {
    fn can_reject_buffered_udp(&self) -> bool {
        matches!(&self.action, ConnectAction::Allow { chain_group, .. }
                if chain_group.can_reject_buffered_udp())
    }
}
#[derive(Debug, Default)]
struct AutoQuicTargets {
    literal: HashSet<NetLocation>,
    named: HashMap<u16, HashSet<String>>,
}

impl AutoQuicTargets {
    fn new(rules: &[ConnectRule]) -> Self {
        let mut targets = Self::default();
        for endpoint in rules.iter().filter_map(ConnectRule::auto_quic_target) {
            if let Some(hostname) = endpoint.address().hostname() {
                targets
                    .named
                    .entry(endpoint.port())
                    .or_default()
                    .insert(hostname.to_owned());
            } else {
                targets.literal.insert(endpoint.clone());
            }
        }
        targets
    }

    fn authority(&self, endpoint: &NetLocation) -> Option<crate::sniff::udp::AutoAuthority> {
        use crate::sniff::udp::AutoAuthority;
        if let Some(hostname) = endpoint.address().hostname() {
            let authorized = self.named.get(&endpoint.port())?;
            let name = domain::normalize(hostname).ok()?;
            return authorized
                .contains(name.as_ref())
                .then_some(AutoAuthority::Named);
        }
        self.literal
            .contains(endpoint)
            .then_some(AutoAuthority::Literal)
    }
}
impl ClientProxySelector {
    pub(crate) fn should_sniff(&self, target: &PreparedDestination) -> bool {
        target.destination.should_sniff(HostInspection {
            enabled: self.sniff_enabled,
            has_hostname_rules: self.inspection.has_hostname_rules,
        })
    }

    pub(crate) fn wants_hostname_hint(&self) -> bool {
        self.sniff_enabled && self.inspection.has_hostname_rules
    }

    pub(crate) fn has_protocol_rules(&self) -> bool {
        self.inspection.has_udp_protocol_rules
    }

    pub(crate) fn quic_auto_authority(
        &self,
        target: &PreparedDestination,
    ) -> Option<crate::sniff::udp::AutoAuthority> {
        self.inspection
            .auto_quic_targets
            .authority(target.destination.connection_target().endpoint())
    }

    pub(crate) fn can_reject_buffered_udp(&self) -> bool {
        self.inspection.has_rejecting_udp_profiles
    }

    pub(crate) fn tcp_inspection(&self, target: &PreparedDestination) -> TcpInspection {
        if !self.inspection.has_tcp_protocol_rules && !self.inspection.has_tcp_inspection_profiles {
            return TcpInspection::Unneeded;
        }
        let target = target.destination.connection_target();
        let endpoint = target.endpoint();
        let Ok(hostname) = endpoint
            .address()
            .hostname()
            .map(domain::normalize)
            .transpose()
        else {
            return TcpInspection::BeforeRoute;
        };
        let ip = target
            .resolved_addr()
            .or_else(|| endpoint.socket_addr())
            .map(|address| address.ip().to_canonical());
        self.preflight(hostname.as_deref(), ip, endpoint.port())
    }
    fn preflight(&self, hostname: Option<&str>, ip: Option<IpAddr>, port: u16) -> TcpInspection {
        // This precheck only decides whether to inspect the prefix. The ordered
        // routing pass still owns DNS, applying the action and cache updates.
        for rule in &self.rules {
            let Some(step) = rule.tcp_preflight_step(hostname, ip, port) else {
                return TcpInspection::BeforeRoute;
            };
            match step {
                RuleStep::Select => {
                    return rule
                        .profile_tcp_inspection_settings()
                        .map_or(TcpInspection::Unneeded, TcpInspection::SelectedProfile);
                }
                RuleStep::Skip => {}
                RuleStep::ResolveSameRule => return TcpInspection::BeforeRoute,
            }
        }
        TcpInspection::Unneeded
    }
}
