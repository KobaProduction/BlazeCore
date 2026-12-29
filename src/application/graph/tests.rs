use super::*;
use blazecore_domain::graph::DatagramSupport::{Independent, RequiresPrefix, Unavailable};
use blazecore_domain::graph::{ChoiceKind, Layout, LeafRestrictions};

fn leaf(key: usize) -> Node {
    Node::leaf(
        LeafKey(key),
        LeafRestrictions {
            direct: false,
            initial_only: false,
        },
    )
}
fn choice(key: usize, name: &str, kind: ChoiceKind, members: Vec<Node>) -> Node {
    Node::Choice(Choice {
        key: ChoiceKey(key),
        name: name.into(),
        kind,
        labels: (0..members.len()).map(|i| i.to_string()).collect(),
        members,
        static_eligible: None,
    })
}
#[derive(Default)]
struct Effects {
    counters: Vec<(ChoiceKey, bool)>,
    automatic: Vec<bool>,
    unavailable: Option<(ChoiceKey, usize)>,
}
impl ChoiceEffects for Effects {
    fn member_available(&self, choice: &Choice, index: usize) -> bool {
        self.unavailable != Some((choice.key, index))
    }
    fn next(&mut self, key: ChoiceKey, udp: bool) -> u32 {
        let count = self
            .counters
            .iter()
            .filter(|value| **value == (key, udp))
            .count();
        self.counters.push((key, udp));
        count as u32
    }
    fn automatic(&mut self, choice: &Choice, eligible: &[usize], udp: bool) -> Option<usize> {
        self.automatic.push(udp);
        eligible
            .iter()
            .rev()
            .copied()
            .find(|&index| self.member_available(choice, index))
    }
}
#[derive(Default)]
struct Sink {
    keys: Vec<LeafKey>,
    names: Vec<String>,
}
impl LeafSink for Sink {
    fn checkpoint(&self) -> usize {
        self.keys.len()
    }
    fn push(&mut self, key: LeafKey, _: LeafCapabilities) {
        self.keys.push(key);
    }
    fn report_choice(&mut self, _: usize, name: &str) {
        self.names.push(name.to_owned());
    }
}
#[test]
fn unsupported_udp_preflight_does_not_advance_earlier_rr() {
    let root = Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        leaf(2),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[true, true, false])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    assert_eq!(
        select(&graph, &Choices::new(), &mut effects, &mut sink, true),
        Err(SelectionUnavailable)
    );
    assert!(effects.counters.is_empty());
    assert!(sink.keys.is_empty());
}
#[test]
fn udp_relay_requires_a_datagram_prefix_across_pooled_hops() {
    let root = Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        leaf(2),
        leaf(3),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[Unavailable, Independent, RequiresPrefix, RequiresPrefix])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    for _ in 0..2 {
        sink.keys.clear();
        select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
        assert_eq!(sink.keys, [LeafKey(1), LeafKey(2), LeafKey(3)]);
    }
    sink.keys.clear();
    select(&graph, &Choices::new(), &mut effects, &mut sink, false).unwrap();
    assert_eq!(sink.keys, [LeafKey(0), LeafKey(2), LeafKey(3)]);
}

#[test]
fn udp_over_stream_alternative_remains_available_after_a_tcp_only_prefix() {
    use blazecore_domain::graph::DatagramSupport::{Independent, RequiresPrefix, Unavailable};

    let root = Node::sequence(vec![
        leaf(0),
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(1), leaf(2)]),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[Unavailable, RequiresPrefix, Independent])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(0), LeafKey(2)]);
}

#[test]
fn rr_counters_distinguish_occurrences_and_flow_network() {
    let graph = Layout::new(Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        choice(1, "", ChoiceKind::RoundRobin, vec![leaf(2), leaf(3)]),
    ]))
    .unwrap()
    .finalize(&[true; 4])
    .unwrap();
    let mut effects = Effects::default();
    for udp in [false, true, false] {
        let mut sink = Sink::default();
        select(&graph, &Choices::new(), &mut effects, &mut sink, udp).unwrap();
        let expected = if effects.counters.len() > 4 {
            [LeafKey(1), LeafKey(3)]
        } else {
            [LeafKey(0), LeafKey(2)]
        };
        assert_eq!(sink.keys, expected);
    }
}
#[test]
fn manual_selection_pins_an_entire_unequal_alternative() {
    let graph = Layout::new(choice(
        0,
        "route",
        ChoiceKind::Manual,
        vec![leaf(0), Node::sequence(vec![leaf(1), leaf(2)])],
    ))
    .unwrap()
    .finalize(&[false, false, true])
    .unwrap();
    let mut effects = Effects::default();
    let mut choices = Choices::from([("route".into(), "1".into())]);
    let mut sink = Sink::default();
    select(&graph, &choices, &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    choices.insert("route".into(), "0".into());
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    assert_eq!(
        select(&graph, &choices, &mut effects, &mut Sink::default(), true),
        Err(SelectionUnavailable)
    );
}
fn unavailable(index: usize) -> Effects {
    Effects {
        unavailable: Some((ChoiceKey(1), index)),
        ..Default::default()
    }
}

#[test]
fn static_round_robin_skips_unavailable_nested_choices_without_selecting_them() {
    let inner = choice(1, "inner", ChoiceKind::Automatic, vec![leaf(0)]);
    let root = choice(0, "", ChoiceKind::RoundRobin, vec![inner, leaf(1)]);
    let graph = Layout::new(root).unwrap().finalize(&[true; 2]).unwrap();
    let mut effects = unavailable(0);
    let mut sink = Sink::default();
    select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1)]);
    assert!(effects.automatic.is_empty());
    assert_eq!(effects.counters, [(ChoiceKey(0), true)]);
}

#[test]
fn dead_independent_exit_requires_a_datagram_prefix_for_the_live_relay() {
    let root = Node::sequence(vec![
        choice(0, "", ChoiceKind::RoundRobin, vec![leaf(0), leaf(1)]),
        choice(1, "auto", ChoiceKind::Automatic, vec![leaf(2), leaf(3)]),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[Unavailable, Independent, RequiresPrefix, Independent])
        .unwrap();
    let mut effects = unavailable(1);
    let mut sink = Sink::default();
    select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    assert_eq!(effects.automatic, [true]);
}

#[test]
fn total_outage_still_reaches_the_direct_automatic_selection() {
    let root = Node::sequence(vec![
        leaf(0),
        choice(0, "auto", ChoiceKind::Automatic, vec![leaf(1)]),
    ]);
    let graph = Layout::new(root).unwrap().finalize(&[true; 2]).unwrap();
    let mut effects = Effects {
        unavailable: Some((ChoiceKey(0), 0)),
        ..Default::default()
    };
    let mut sink = Sink::default();
    let result = select(&graph, &Choices::new(), &mut effects, &mut sink, true);
    assert_eq!(result, Err(SelectionUnavailable));
    assert_eq!(effects.automatic, [true]);
}

#[test]
fn automatic_health_uses_flow_network_even_on_nonterminal_branch() {
    let root = Node::sequence(vec![
        choice(0, "auto", ChoiceKind::Automatic, vec![leaf(0), leaf(1)]),
        leaf(2),
    ]);
    let graph = Layout::new(root)
        .unwrap()
        .finalize(&[false, false, true])
        .unwrap();
    let mut effects = Effects::default();
    let mut sink = Sink::default();
    select(&graph, &Choices::new(), &mut effects, &mut sink, true).unwrap();
    assert_eq!(sink.keys, [LeafKey(1), LeafKey(2)]);
    assert_eq!(effects.automatic, [true]);
    assert!(effects.counters.is_empty());
}
