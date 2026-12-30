//! Complete-path selection over an immutable domain graph.
use blazecore_domain::graph::{
    Choice, ChoiceKey, ChoiceKind, DatagramPath, LeafCapabilities, LeafKey, MAX_PATH_HOPS, Node,
    RuntimeGraph,
};
use blazecore_domain::manual_selection::Choices;

pub trait ChoiceEffects {
    /// Inspect a nested candidate without advancing selection or reserving load.
    fn member_available(&self, choice: &Choice, index: usize) -> bool;
    fn next(&mut self, key: ChoiceKey, udp_flow: bool) -> u32;
    fn automatic(&mut self, choice: &Choice, eligible: &[usize], udp_flow: bool) -> Option<usize>;
}

pub trait LeafSink {
    fn checkpoint(&self) -> usize;
    fn push(&mut self, key: LeafKey, capabilities: LeafCapabilities);
    fn report_choice(&mut self, start: usize, name: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectionUnavailable;

pub fn select(
    graph: &RuntimeGraph,
    choices: &Choices,
    effects: &mut impl ChoiceEffects,
    sink: &mut impl LeafSink,
    udp_flow: bool,
) -> Result<(), SelectionUnavailable> {
    let path = DatagramPath {
        required: udp_flow,
        prefix_available: true,
    };
    if !eligible(graph.root(), path, &|choice, index| {
        member_allowed(choice, index, choices)
    }) {
        return Err(SelectionUnavailable);
    }
    let mut selection = Selection {
        udp_flow,
        choices,
        effects,
        sink,
    };
    selection.select_node(graph.root(), path).map(|_| ())
}

fn eligible(node: &Node, path: DatagramPath, allowed: &impl Fn(&Choice, usize) -> bool) -> bool {
    node.required_input(path.required, allowed)
        .is_some_and(|required| !required || path.prefix_available)
}

fn member_allowed(choice: &Choice, index: usize, choices: &Choices) -> bool {
    choice.kind != ChoiceKind::Manual || choices.get(&choice.name) == Some(&choice.labels[index])
}

struct Selection<'a, E, S> {
    udp_flow: bool,
    choices: &'a Choices,
    effects: &'a mut E,
    sink: &'a mut S,
}

impl<E: ChoiceEffects, S: LeafSink> Selection<'_, E, S> {
    fn choice_index(
        &mut self,
        choice: &Choice,
        path: DatagramPath,
    ) -> Result<usize, SelectionUnavailable> {
        if let Some(indices) = choice.static_members(path) {
            return round_robin(choice.key, indices, self.udp_flow, self.effects);
        }
        let indices = self.eligible_members(choice, path);
        if indices.is_empty() {
            return Err(SelectionUnavailable);
        }
        if matches!(choice.kind, ChoiceKind::Automatic | ChoiceKind::BestEffort) {
            return self
                .effects
                .automatic(choice, &indices, self.udp_flow)
                .filter(|index| indices.contains(index))
                .ok_or(SelectionUnavailable);
        }
        round_robin(choice.key, &indices, self.udp_flow, self.effects)
    }

    fn nested_available(&self, choice: &Choice, index: usize) -> bool {
        match choice.kind {
            ChoiceKind::Automatic => self.effects.member_available(choice, index),
            _ => member_allowed(choice, index, self.choices),
        }
    }

    fn eligible_members(&self, choice: &Choice, path: DatagramPath) -> Vec<usize> {
        // Only inspect health below this choice. Its own policy must see the
        // complete set of usable paths so it can schedule a recheck on failure.
        let available = |nested: &Choice, index| self.nested_available(nested, index);
        choice
            .members
            .iter()
            .enumerate()
            .filter_map(|(index, member)| {
                (member_allowed(choice, index, self.choices) && eligible(member, path, &available))
                    .then_some(index)
            })
            .collect()
    }
}

fn round_robin(
    key: ChoiceKey,
    eligible: &[usize],
    udp_flow: bool,
    effects: &mut impl ChoiceEffects,
) -> Result<usize, SelectionUnavailable> {
    if eligible.is_empty() {
        return Err(SelectionUnavailable);
    }
    Ok(eligible[effects.next(key, udp_flow) as usize % eligible.len()])
}

impl<E: ChoiceEffects, S: LeafSink> Selection<'_, E, S> {
    fn select_node(
        &mut self,
        node: &Node,
        path: DatagramPath,
    ) -> Result<bool, SelectionUnavailable> {
        match node {
            Node::Leaf(leaf) => {
                self.sink.push(leaf.key, leaf.capabilities);
                Ok(leaf.capabilities.udp.available(path.prefix_available))
            }
            Node::Sequence(nodes) => self.select_sequence(nodes, path),
            Node::Choice(choice) => self.select_choice(choice, path),
        }
    }

    fn select_choice(
        &mut self,
        choice: &Choice,
        path: DatagramPath,
    ) -> Result<bool, SelectionUnavailable> {
        let selected = self.choice_index(choice, path)?;
        let start = self.sink.checkpoint();
        let udp = self.select_node(&choice.members[selected], path)?;
        if !choice.name.is_empty() {
            self.sink.report_choice(start, &choice.name);
        }
        Ok(udp)
    }

    fn prefix_required(&self, node: &Node, udp: bool) -> Result<bool, SelectionUnavailable> {
        if !udp {
            return Ok(false);
        }
        node.required_input(true, &|choice, index| self.nested_available(choice, index))
            // Let the actual selection handle an outage, including rechecks.
            .or_else(|| {
                node.required_input(true, &|choice, index| {
                    member_allowed(choice, index, self.choices)
                })
            })
            .ok_or(SelectionUnavailable)
    }

    fn select_sequence(
        &mut self,
        nodes: &[Node],
        mut path: DatagramPath,
    ) -> Result<bool, SelectionUnavailable> {
        // Propagate the required carrier backwards before selecting branches forwards.
        let mut required_after = [false; MAX_PATH_HOPS];
        let requirements = &mut required_after[..nodes.len()];
        for (node, required) in nodes.iter().zip(requirements.iter_mut()).rev() {
            *required = path.required;
            path.required = self.prefix_required(node, path.required)?;
        }
        for (node, &required) in nodes.iter().zip(requirements.iter()) {
            path.required = required;
            path.prefix_available = self.select_node(node, path)?;
        }
        Ok(path.prefix_available)
    }
}

#[cfg(test)]
mod tests;
