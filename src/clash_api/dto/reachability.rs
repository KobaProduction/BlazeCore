//! Read-only controller preview. Every hop needs a usable branch. The final
//! hop determines advertised UDP support independently of transient outages.
use super::{CatalogNode, Choices, Generation, GroupType, HashMap};
use crate::config::{ClientChain, ConfigSelection};
use crate::control::catalog::api_group;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Target {
    UdpCapability,
    Udp,
    Tcp,
}

type Key<'a> = (&'a str, Target);
type Results<'a> = HashMap<Key<'a>, bool>;

pub(super) fn reachable(
    generation: &Generation,
    choices: &Choices,
    name: &str,
    target: Target,
) -> bool {
    let root = (name, target);
    let mut pending = vec![(root, false)];
    let mut answers = Results::new();
    while let Some((key, expanded)) = pending.pop() {
        if expanded {
            let result = evaluate(generation, choices, key, &answers);
            answers.insert(key, result);
        } else if let std::collections::hash_map::Entry::Vacant(entry) = answers.entry(key) {
            entry.insert(false);
            pending.push((key, true));
            dependencies(generation, choices, key, &mut pending);
        }
    }
    answers[&root]
}

fn dependencies<'a>(
    generation: &'a Generation,
    choices: &'a Choices,
    (name, target): Key<'a>,
    pending: &mut Vec<(Key<'a>, bool)>,
) {
    match generation.catalog.nodes.get(name) {
        Some(CatalogNode::Chain(chain)) => {
            pending.extend(hops(chain, target).flatten().map(|key| (key, false)));
        }
        Some(CatalogNode::Group {
            group_type: GroupType::Selector,
            ..
        }) => {
            pending.extend(
                choices
                    .get(name)
                    .map(|selected| ((selected.as_str(), target), false)),
            );
        }
        Some(CatalogNode::Group { members, .. }) => {
            let keys = members.iter().map(|member| (member.as_str(), target));
            pending.extend(keys.map(|key| (key, false)));
        }
        _ => {}
    }
}

fn evaluate(
    generation: &Generation,
    choices: &Choices,
    (name, target): Key<'_>,
    answers: &Results<'_>,
) -> bool {
    let available = |member: &str| answers.get(&(member, target)) == Some(&true);
    match generation.catalog.nodes.get(name) {
        Some(CatalogNode::Chain(chain)) => hops(chain, target)
            .all(|mut alternatives| alternatives.any(|key| answers.get(&key) == Some(&true))),
        Some(CatalogNode::Group {
            group_type: GroupType::Selector,
            ..
        }) => choices.get(name).is_some_and(|member| available(member)),
        Some(CatalogNode::Group { members, .. }) => {
            let group = generation.catalog.selection.automatic.0.get(name);
            members.iter().any(|member| {
                available(member)
                    && (target == Target::UdpCapability
                        || group.is_none_or(|g| g.check_member(member, false)))
            })
        }
        _ => target == Target::Tcp || generation.leaf_udp_support.get(name) == Some(&true),
    }
}

fn hops(
    chain: &ClientChain,
    target: Target,
) -> impl Iterator<Item = impl Iterator<Item = Key<'_>>> {
    let count = chain.hops.iter().count();
    chain.hops.iter().enumerate().filter_map(move |(i, hop)| {
        let terminal = i + 1 == count;
        if !terminal && target == Target::UdpCapability {
            return None;
        }
        let required = if terminal { target } else { Target::Tcp };
        Some(hop.selections().iter().map(move |selection| {
            let name = match selection {
                ConfigSelection::GroupName(name) => api_group(name),
                ConfigSelection::Config(client) => client
                    .control
                    .as_ref()
                    .map_or("DIRECT", |origin| origin.name.as_ref()),
            };
            (name, required)
        }))
    })
}
