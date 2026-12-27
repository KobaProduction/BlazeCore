use super::{Kind, Network, Outcome, PortCase, Predicate, TrafficProjection};
use std::sync::Arc;

/// None leaves a possible match dependent on flow metadata. A lookup is
/// possible only when a still-reachable IP branch could request it.
#[derive(Default)]
pub struct DnsEvaluation {
    pub outcome: Option<Outcome>,
    pub may_resolve: bool,
}

impl DnsEvaluation {
    fn leaf(outcome: Option<Outcome>) -> Self {
        let may_resolve = matches!(outcome, Some(Outcome::Unknown { may_resolve: true }));
        Self {
            outcome,
            may_resolve,
        }
    }
}

fn dns_combine(values: impl Iterator<Item = DnsEvaluation>, and: bool) -> DnsEvaluation {
    let (mut missing, mut reachable) = (false, false);
    let known = values.filter_map(|value| {
        missing |= value.outcome.is_none();
        reachable |= value.may_resolve;
        value.outcome
    });
    let result = Outcome::combine(known, and);
    let outcome = match (missing, and, result) {
        (true, true, Outcome::Match) => None,
        (true, false, Outcome::Miss | Outcome::Unknown { .. }) => None,
        (_, _, result) => Some(result),
    };
    let may_resolve = reachable && !matches!(outcome, Some(Outcome::Match | Outcome::Miss));
    DnsEvaluation {
        outcome,
        may_resolve,
    }
}

#[derive(Clone, Copy)]
struct DnsFacts<'a> {
    name: &'a str,
    network: Network,
}

fn dns_port_outcome(facts: DnsFacts<'_>, cases: &[PortCase], inverted: bool) -> DnsEvaluation {
    let values = cases.iter().map(|(port, predicate)| {
        let result = predicate.dns_value(facts, inverted);
        if *port == 0 {
            result
        } else {
            dns_combine([DnsEvaluation::default(), result].into_iter(), !inverted)
        }
    });
    dns_combine(values, inverted)
}

impl Predicate {
    /// The port and protocol of a DNS packet are not facts about its future flow.
    pub fn evaluate_dns(&self, name: &str, network: Network) -> DnsEvaluation {
        self.dns_value(DnsFacts { name, network }, false)
    }

    fn dns_value(&self, facts: DnsFacts<'_>, inverted: bool) -> DnsEvaluation {
        let evaluate = |p: &Arc<Predicate>| p.dns_value(facts, inverted);
        match &self.kind {
            Kind::Any(parts) => dns_combine(parts.iter().map(evaluate), inverted),
            Kind::All(parts) => dns_combine(parts.iter().map(evaluate), !inverted),
            Kind::Not(p) => p.dns_value(facts, !inverted),
            Kind::ByPort(cases) => dns_port_outcome(facts, cases, inverted),
            _ => DnsEvaluation::leaf(
                self.dns_leaf(facts)
                    .map(|value| if inverted { value.negate() } else { value }),
            ),
        }
    }

    fn dns_leaf(&self, facts: DnsFacts<'_>) -> Option<Outcome> {
        match &self.kind {
            Kind::Ports(_) => None,
            Kind::Networks(_) | Kind::Protocols(_) => {
                match TrafficProjection::Network(facts.network).project(&self.kind) {
                    Outcome::Unknown { .. } => None,
                    known => Some(known),
                }
            }
            _ => Some(self.evaluate(Some(facts.name), None, 0)),
        }
    }
}
