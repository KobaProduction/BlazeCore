use super::*;
use crate::dns::DnsRoute;
use crate::rules::Network;

/// Share only immutable matching data with DNS. Capturing the selector itself
/// would retain its resolver and proxy chains for the lifetime of the pool.
pub(super) struct DnsRule {
    predicate: Arc<Predicate>,
    route: DnsRoute,
    no_resolve: bool,
    fallback: bool,
}

impl From<&ConnectRule> for DnsRule {
    fn from(rule: &ConnectRule) -> Self {
        let route = match &rule.action {
            ConnectAction::Block => DnsRoute::Block,
            ConnectAction::Allow { chain_group, .. } if chain_group.is_direct_only() => {
                DnsRoute::Direct
            }
            ConnectAction::Allow { chain_group, .. } if !chain_group.may_connect_directly() => {
                DnsRoute::Proxy
            }
            _ => DnsRoute::Unknown,
        };
        Self {
            predicate: Arc::clone(&rule.predicate),
            route,
            no_resolve: rule.no_resolve,
            fallback: rule.policy_default.is_some(),
        }
    }
}

enum DnsStep {
    Select(DnsRoute),
    Possible,
    Defer,
    Skip,
}

impl DnsRule {
    fn decide(&self, name: &str, network: Network, state: &mut Candidates) -> DnsStep {
        let evaluation = self.predicate.evaluate_dns(name, network);
        let can_lookup = evaluation.may_resolve && !self.no_resolve;
        match evaluation.outcome {
            None => {
                state.lookup_possible |= can_lookup;
                DnsStep::Possible
            }
            Some(Outcome::Miss) => DnsStep::Skip,
            Some(Outcome::Match) => DnsStep::Select(self.route),
            Some(Outcome::Unknown { .. }) => state.ip_step(can_lookup),
        }
    }
}

#[derive(Default)]
struct Candidates {
    strategy: DomainStrategy,
    possible: Option<DnsRoute>,
    deferred: Option<DnsRoute>,
    lookup_possible: bool,
}

impl Candidates {
    fn ip_step(&mut self, can_lookup: bool) -> DnsStep {
        // no_resolve prevents a new lookup but can use an earlier rule's answers.
        self.lookup_possible |= can_lookup;
        if !self.lookup_possible {
            return DnsStep::Skip;
        }
        match self.strategy {
            DomainStrategy::AsIs => DnsStep::Skip,
            DomainStrategy::IpIfNonMatch => DnsStep::Defer,
            DomainStrategy::IpOnDemand => DnsStep::Possible,
        }
    }
}

impl ClientProxySelector {
    pub(super) fn routed_dns(&self, context: &DnsContext) -> Arc<DnsContext> {
        let rules: Vec<_> = self.rules.iter().map(DnsRule::from).collect();
        let strategy = self.strategy;
        context.with_routing(move |name: &str| dns_route(&rules, strategy, name))
    }
}

/// Resolve a DNS question only when every possible first match agrees.
/// An IPIfNonMatch candidate matters only after the explicit first pass.
fn merge(candidate: Option<DnsRoute>, next: DnsRoute) -> DnsRoute {
    match candidate {
        Some(previous) if previous != next => DnsRoute::Unknown,
        _ => next,
    }
}

pub(super) fn dns_route(rules: &[DnsRule], strategy: DomainStrategy, name: &str) -> DnsRoute {
    let Ok(name) = domain::normalize(name) else {
        return DnsRoute::Block;
    };
    let route = |network| network_route(rules, strategy, &name, network);
    merge(Some(route(Network::Tcp)), route(Network::Udp))
}

fn network_route(
    rules: &[DnsRule],
    strategy: DomainStrategy,
    name: &str,
    network: Network,
) -> DnsRoute {
    let mut state = Candidates {
        strategy,
        ..Default::default()
    };
    for rule in rules {
        if rule.fallback {
            return merge(state.possible, merge(state.deferred, rule.route));
        }
        match rule.decide(name, network, &mut state) {
            DnsStep::Select(route) => return merge(state.possible, route),
            DnsStep::Possible => state.possible = Some(merge(state.possible, rule.route)),
            DnsStep::Defer => state.deferred = Some(merge(state.deferred, rule.route)),
            DnsStep::Skip => {}
        }
    }
    DnsRoute::Unknown
}
