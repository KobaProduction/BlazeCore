use super::*;
use std::collections::HashSet;
use std::time::Duration;

struct Fixture {
    members: Vec<String>,
    eligible: HashSet<&'static str>,
    state: SelectionState,
    plan: Balancer<'static>,
    now: Instant,
}

impl Fixture {
    fn new(strategy: Strategy) -> Self {
        Self {
            members: ["a", "b", "c"].map(String::from).to_vec(),
            eligible: HashSet::from(["a", "b", "c"]),
            state: SelectionState::default(),
            plan: Balancer {
                strategy,
                policy: Policy {
                    interval: Duration::from_secs(10),
                    timeout: Duration::from_secs(1),
                    tolerance: 10,
                    lazy: true,
                },
                fallback: Some("c"),
            },
            now: Instant::now(),
        }
    }

    fn set(&mut self, values: [Option<u16>; 3]) {
        for (member, value) in self.members.iter().zip(values) {
            self.state
                .record_if_current(member, self.state.revision(), value, self.now);
        }
    }

    fn pick(&mut self, udp: bool) -> Option<String> {
        let options = Candidates {
            members: &self.members,
            eligible: &self.eligible,
        };
        self.state.select(self.plan, options, udp, self.now, |_| 0)
    }
}

#[test]
fn round_robin_skips_failed_and_ineligible_members_and_recovers() {
    let mut group = Fixture::new(Strategy::RoundRobin);
    assert_eq!(group.pick(false).as_deref(), Some("a"));
    assert_eq!(group.pick(false).as_deref(), Some("b"));
    group.set([None, Some(11), Some(1)]);
    for _ in 0..6 {
        assert_eq!(group.pick(false).as_deref(), Some("b"));
    }
    group.set([Some(8), Some(11), Some(1)]);
    assert_eq!(group.pick(false).as_deref(), Some("a"));
    assert_eq!(group.pick(true).as_deref(), Some("a"));
    group.eligible.remove("b");
    assert_eq!(group.pick(true).as_deref(), Some("a"));
}

#[test]
fn explicit_reserve_never_competes_with_a_healthy_primary() {
    for strategy in [
        Strategy::Latency,
        Strategy::RoundRobin,
        Strategy::Priority,
        Strategy::LeastLoad,
    ] {
        let mut group = Fixture::new(strategy);
        group.set([None, Some(120), Some(1)]);
        assert_eq!(group.pick(false).as_deref(), Some("b"));
        group.set([None, None, Some(1)]);
        assert_eq!(group.pick(false).as_deref(), Some("c"));
        group.eligible.remove("c");
        assert_eq!(group.pick(false), None);
        group.eligible.insert("c");
        group.set([Some(200), None, Some(1)]);
        assert_eq!(group.pick(false).as_deref(), Some("a"));
        group.now += Duration::from_secs(22);
        assert_eq!(group.pick(false), None);
    }
}

#[test]
fn priority_uses_configuration_order_and_fences_old_probes() {
    let mut group = Fixture::new(Strategy::Priority);
    group.set([Some(80), Some(1), Some(2)]);
    assert_eq!(group.pick(false).as_deref(), Some("a"));
    group.set([None, Some(1), Some(2)]);
    assert_eq!(group.pick(false).as_deref(), Some("b"));
    group.set([None, None, None]);
    assert!(group.pick(false).is_none());
    group.state.choices_changed();
    group.state.record_if_current("a", 0, None, group.now);
    assert_eq!(group.pick(false).as_deref(), Some("a"));
}
