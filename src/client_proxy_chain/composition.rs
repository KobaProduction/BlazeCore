use super::*;
use crate::config::{GlobalLimits, GroupType, ResolvedClientConfig, ResolvedClientHop};
use crate::control::selection::SelectionView;
use crate::option_util::OneOrSome;
use crate::tcp::proxy_connector_impl::ProxyConnectorImpl;
use blazecore_application::graph::{ChoiceEffects, LeafSink};
#[cfg(test)]
use blazecore_domain::graph::LeafRestrictions;
use blazecore_domain::graph::{
    Choice, ChoiceKey, ChoiceKind, DatagramSupport, GraphError, Layout, LeafCapabilities, LeafKey,
    Node, PathCapabilities, RuntimeGraph,
};
use std::io;

struct Leaf {
    origin: Option<MemberOrigin>,
    initial: Option<Arc<InitialHopEntry>>,
    proxy: Option<Arc<dyn ProxyConnector>>,
}
struct SelectedLeaf<'a> {
    leaf: &'a Leaf,
    capabilities: LeafCapabilities,
    shared_groups: usize,
}
pub(crate) struct Composition {
    graph: RuntimeGraph,
    leaves: Vec<Leaf>,
    next: Vec<[AtomicU32; 2]>,
    selection: Option<Arc<SelectionView>>,
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "selected branch cannot carry this flow",
    )
}
fn graph_error(error: GraphError) -> io::Error {
    let message = match error {
        GraphError::EmptySequence => "chain cannot be empty",
        GraphError::InvalidChoice => "choice requires nonempty, labeled members",
        GraphError::DepthLimit => "client composition exceeds 64 levels",
        GraphError::InitialOnly { .. } => "connector is only supported at hop 0",
        GraphError::SizeLimit => "client composition exceeds 16384 nodes or 64 hops",
        _ => "invalid route graph bindings",
    };
    crate::config::composition::invalid(message)
}
fn counters(count: usize) -> Vec<[AtomicU32; 2]> {
    (0..count)
        .map(|_| [AtomicU32::new(0), AtomicU32::new(0)])
        .collect()
}

struct Effects<'a> {
    next: &'a [[AtomicU32; 2]],
    view: Option<&'a SelectionView>,
    loads: Option<load::Reservations>,
}
impl ChoiceEffects for Effects<'_> {
    fn member_available(&self, choice: &Choice, index: usize) -> bool {
        self.view
            .and_then(|view| view.automatic.0.get(&choice.name))
            .is_some_and(|group| group.member_available(&choice.labels[index]))
    }

    fn next(&mut self, key: ChoiceKey, udp_flow: bool) -> u32 {
        self.next[key.0][usize::from(udp_flow)].fetch_add(1, Ordering::Relaxed)
    }
    fn automatic(&mut self, choice: &Choice, eligible: &[usize], udp_flow: bool) -> Option<usize> {
        let names = eligible
            .iter()
            .map(|index| choice.labels[*index].as_str())
            .collect();
        let group = self.view?.automatic.0.get(&choice.name)?;
        let selected = if let Some(loads) = &mut self.loads {
            let (selected, lease) = group.select_for_flow(&names, udp_flow)?;
            loads.extend(lease);
            selected
        } else {
            group.choose(&names, udp_flow)?
        };
        eligible
            .iter()
            .copied()
            .find(|index| choice.labels[*index] == selected)
    }
}
struct Sink<'a> {
    bindings: &'a [Leaf],
    selected: Vec<SelectedLeaf<'a>>,
}
impl LeafSink for Sink<'_> {
    fn checkpoint(&self) -> usize {
        self.selected.len()
    }
    fn push(&mut self, key: LeafKey, capabilities: LeafCapabilities) {
        self.selected.push(SelectedLeaf {
            leaf: &self.bindings[key.0],
            capabilities,
            shared_groups: 0,
        });
    }
    fn report_choice(&mut self, start: usize, name: &str) {
        let mut reported = false;
        for selected in &mut self.selected[start..] {
            if let Some(depth) = selected
                .leaf
                .origin
                .as_ref()
                .and_then(|origin| origin.path.iter().position(|(group, _)| group == name))
            {
                if reported {
                    selected.shared_groups = selected.shared_groups.max(depth + 1);
                }
                reported = true;
            }
        }
    }
}
impl Composition {
    #[cfg(unix)]
    pub(super) fn tcp_selection_indices(&self) -> Vec<u32> {
        self.next
            .iter()
            .map(|next| next[0].load(Ordering::Relaxed))
            .collect()
    }
    #[cfg(unix)]
    pub(super) fn restore_tcp_selection_indices(&self, indices: &[u32]) {
        assert_eq!(indices.len(), self.next.len());
        for (next, &index) in self.next.iter().zip(indices) {
            next[0].store(index, Ordering::Relaxed);
        }
    }
    pub(super) fn build(
        hops: OneOrSome<ResolvedClientHop>,
        resolver: Arc<dyn Resolver>,
        limits: GlobalLimits,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Arc<Self>> {
        crate::config::composition::validate(&hops)?;
        let selection = selection_view(&hops);
        let mut draft = Draft::default();
        let root = draft.sequence(hops, true)?;
        let layout = draft.layout(root)?;
        let next = counters(layout.choice_count());
        let mut leaves = Vec::with_capacity(layout.leaf_count());
        let mut udp = Vec::with_capacity(layout.leaf_count());
        for (config, first) in draft.clients {
            let (leaf, supported) = bind(config, first, &resolver, limits, factory)?;
            leaves.push(leaf);
            udp.push(supported);
        }
        let graph = layout.finalize(&udp).map_err(graph_error)?;
        Ok(Arc::new(Self {
            graph,
            leaves,
            next,
            selection,
        }))
    }
    pub(super) fn select(&self, udp: bool) -> io::Result<SelectedPath> {
        self.choose(udp, Some(Vec::new()))
    }
    pub(super) fn choose(
        &self,
        udp: bool,
        loads: Option<load::Reservations>,
    ) -> io::Result<SelectedPath> {
        let choices = self
            .selection
            .as_ref()
            .map(|view| view.snapshot())
            .unwrap_or_default();
        let mut effects = Effects {
            loads,
            next: &self.next,
            view: self.selection.as_deref(),
        };
        let mut sink = Sink {
            bindings: &self.leaves,
            selected: Vec::new(),
        };
        blazecore_application::graph::select(&self.graph, &choices, &mut effects, &mut sink, udp)
            .map_err(|_| unsupported())?;
        Ok(pinned(&sink.selected, effects.loads.unwrap_or_default()))
    }
    pub(super) fn supports_udp(&self) -> bool {
        self.graph.root().supports_udp()
    }
    pub(super) fn num_hops(&self) -> usize {
        self.graph.root().num_hops()
    }
    pub(super) fn direct_only(&self) -> bool {
        self.graph.root().direct_only()
    }
    pub(super) fn may_connect_directly(&self) -> bool {
        self.graph.root().may_connect_directly()
    }
    #[cfg(any(
        test,
        all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )
    ))]
    pub(super) fn record_demand(&self) {
        if !crate::control::url_test::is_background() {
            self.record_node_demand(self.graph.root());
        }
    }
    #[cfg(any(
        test,
        all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )
    ))]
    fn record_node_demand(&self, node: &Node) {
        match node {
            Node::Leaf(leaf) => {
                if let Some(entry) = &self.leaves[leaf.key.0].initial {
                    entry.socket().record_demand();
                }
            }
            Node::Sequence(nodes) => {
                for node in nodes {
                    self.record_node_demand(node);
                }
            }
            Node::Choice(choice) => {
                if let Some(selection) = &self.selection {
                    selection.automatic.touch(&choice.name, false);
                }
                for node in &choice.members {
                    self.record_node_demand(node);
                }
            }
        }
    }
}

fn selection_view(hops: &OneOrSome<ResolvedClientHop>) -> Option<Arc<SelectionView>> {
    hops.iter()
        .flat_map(crate::config::composition::clients)
        .find_map(|client| {
            client
                .control
                .as_ref()
                .map(|origin| origin.selection.clone())
        })
}
#[derive(Default)]
struct Draft {
    clients: Vec<(ResolvedClientConfig, bool)>,
    choices: usize,
}
impl Draft {
    fn layout(&self, root: Node) -> io::Result<Layout> {
        let layout = Layout::new(root).map_err(|error| match error {
            GraphError::InitialOnly { leaf, offset } => {
                crate::config::composition::position_error(&self.clients[leaf.0].0, offset)
            }
            error => graph_error(error),
        })?;
        for (config, first) in &self.clients {
            crate::tcp::chain_builder::validate_client(config, *first)?;
        }
        Ok(layout)
    }
    fn sequence(&mut self, hops: OneOrSome<ResolvedClientHop>, first: bool) -> io::Result<Node> {
        let mut nodes = Vec::new();
        for (index, hop) in hops.into_vec().into_iter().enumerate() {
            nodes.push(self.node(hop, first && index == 0)?);
        }
        Ok(Node::sequence(nodes))
    }
    fn node(&mut self, hop: ResolvedClientHop, first: bool) -> io::Result<Node> {
        match hop {
            ResolvedClientHop::Single(config) => {
                let key = LeafKey(self.clients.len());
                let restrictions = crate::config::composition::position_restrictions(&config);
                self.clients.push((config, first));
                Ok(Node::leaf(key, restrictions))
            }
            ResolvedClientHop::Choice(choice) => self.choice(*choice, first),
        }
    }
    fn choice(
        &mut self,
        choice: crate::config::ResolvedClientChoice,
        first: bool,
    ) -> io::Result<Node> {
        let key = ChoiceKey(self.choices);
        self.choices += 1;
        let mut members = Vec::new();
        for member in choice.members {
            members.push(self.sequence(member.hops, first)?);
        }
        let kind = match choice.group_type {
            GroupType::RoundRobin => ChoiceKind::RoundRobin,
            GroupType::Selector => ChoiceKind::Manual,
            GroupType::UrlTest(_) => ChoiceKind::Automatic,
        };
        Ok(Node::Choice(Choice {
            key,
            name: choice.name,
            kind,
            labels: choice.labels,
            members,
            static_eligible: None,
        }))
    }
}
fn bind(
    mut config: ResolvedClientConfig,
    first: bool,
    resolver: &Arc<dyn Resolver>,
    limits: GlobalLimits,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> io::Result<(Leaf, DatagramSupport)> {
    let origin = config.control.clone();
    let udp = config.protocol.datagram_support();
    let leaf = if first {
        config.control = None;
        let entry = initial(&config, resolver, limits, factory)?;
        Leaf {
            origin,
            initial: Some(entry),
            proxy: None,
        }
    } else {
        let proxy = ProxyConnectorImpl::from_config_for_workers(config, resolver.clone(), factory)?
            .ok_or_else(unsupported)?;
        Leaf {
            origin,
            initial: None,
            proxy: Some(Arc::new(proxy)),
        }
    };
    Ok((leaf, udp))
}
fn initial(
    config: &ResolvedClientConfig,
    resolver: &Arc<dyn Resolver>,
    limits: GlobalLimits,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> io::Result<Arc<InitialHopEntry>> {
    let address = (!config.protocol.is_direct()).then_some(&config.address);
    let entry = Arc::new(crate::tcp::chain_builder::build_initial_hop(
        config,
        address,
        resolver.clone(),
        limits,
        factory,
    )?);
    Ok(entry)
}
fn pinned(leaves: &[SelectedLeaf<'_>], loads: load::Reservations) -> SelectedPath {
    let (origins, shared_groups) = leaves
        .iter()
        .map(|selected| (selected.leaf.origin.clone(), selected.shared_groups))
        .unzip();
    let subsequent = leaves
        .iter()
        .skip(1)
        .map(|selected| selected.leaf.proxy.as_ref().unwrap().clone())
        .collect();
    SelectedPath {
        loads,
        origins,
        shared_groups,
        subsequent,
        initial: leaves[0].leaf.initial.as_ref().unwrap().clone(),
        capabilities: PathCapabilities::from_leaves(leaves.iter().map(|leaf| leaf.capabilities)),
    }
}
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
