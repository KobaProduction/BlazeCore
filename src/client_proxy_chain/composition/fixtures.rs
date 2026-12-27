use super::*;
#[derive(Default)]
struct Pools {
    leaves: Vec<Leaf>,
    udp: Vec<bool>,
    choices: usize,
    pools: Vec<Node>,
}

impl Pools {
    fn bind(&mut self, leaf: Leaf, udp: bool, restrictions: LeafRestrictions) -> Node {
        let key = LeafKey(self.leaves.len());
        self.udp.push(udp);
        self.leaves.push(leaf);
        Node::leaf(key, restrictions)
    }
    fn initial(&mut self, entry: InitialHopEntry) -> Node {
        let direct = matches!(entry, InitialHopEntry::Direct(_));
        let udp = entry.supports_udp();
        let leaf = Leaf {
            origin: None,
            initial: Some(Arc::new(entry)),
            proxy: None,
        };
        self.bind(
            leaf,
            udp,
            LeafRestrictions {
                direct,
                initial_only: direct,
            },
        )
    }
    fn proxy(&mut self, proxy: Box<dyn ProxyConnector>) -> Node {
        let udp = proxy.supports_udp();
        let leaf = Leaf {
            origin: None,
            initial: None,
            proxy: Some(Arc::from(proxy)),
        };
        self.bind(
            leaf,
            udp,
            LeafRestrictions {
                direct: false,
                initial_only: false,
            },
        )
    }
    fn push(&mut self, members: Vec<Node>) {
        self.pools.push(test_pool(members, &mut self.choices))
    }
    fn finish(self) -> Arc<Composition> {
        let Self {
            leaves, udp, pools, ..
        } = self;
        // Pools have no nested choices; keys are assigned in traversal order.
        let layout = Layout::new(Node::sequence(pools)).unwrap();
        let next = counters(layout.choice_count());
        let graph = layout.finalize(&udp).unwrap();
        Arc::new(Composition {
            graph,
            leaves,
            next,
            selection: None,
        })
    }
}
impl Composition {
    pub(in crate::client_proxy_chain) fn from_connectors(
        initial: Vec<InitialHopEntry>,
        subsequent: Vec<Vec<Box<dyn ProxyConnector>>>,
    ) -> Arc<Self> {
        let mut builder = Pools::default();
        let members = initial
            .into_iter()
            .map(|entry| builder.initial(entry))
            .collect();
        builder.push(members);
        for pool in subsequent {
            let members = pool.into_iter().map(|proxy| builder.proxy(proxy)).collect();
            builder.push(members);
        }
        builder.finish()
    }
    fn test_pools(&self) -> Vec<Vec<&Leaf>> {
        let mut pools = Vec::new();
        collect(self.graph.root(), &self.leaves, 0, &mut pools);
        pools
    }
    pub(in crate::client_proxy_chain) fn test_select_indices(
        &self,
        udp: bool,
    ) -> io::Result<Vec<usize>> {
        let selected = self.select(udp)?;
        let pools = self.test_pools();
        let mut indices = vec![
            pools[0]
                .iter()
                .position(|leaf| Arc::ptr_eq(leaf.initial.as_ref().unwrap(), &selected.initial))
                .unwrap(),
        ];
        for (index, hop) in selected.subsequent.iter().enumerate() {
            indices.push(proxy_index(&pools[index + 1], hop));
        }
        Ok(indices)
    }
}
fn proxy_index(pool: &[&Leaf], hop: &Arc<dyn ProxyConnector>) -> usize {
    pool.iter()
        .position(|leaf| {
            leaf.proxy
                .as_ref()
                .is_some_and(|proxy| Arc::ptr_eq(proxy, hop))
        })
        .unwrap()
}
fn collect<'a>(
    node: &Node,
    bindings: &'a [Leaf],
    start: usize,
    pools: &mut Vec<Vec<&'a Leaf>>,
) -> usize {
    match node {
        Node::Leaf(leaf) => {
            pools.resize_with(pools.len().max(start + 1), Vec::new);
            pools[start].push(&bindings[leaf.key.0]);
            start + 1
        }
        Node::Sequence(nodes) => nodes
            .iter()
            .fold(start, |offset, node| collect(node, bindings, offset, pools)),
        Node::Choice(choice) => choice
            .members
            .iter()
            .map(|node| collect(node, bindings, start, pools))
            .max()
            .unwrap(),
    }
}
fn test_pool(mut members: Vec<Node>, choices: &mut usize) -> Node {
    if members.len() == 1 {
        return members.pop().unwrap();
    }
    let key = ChoiceKey(*choices);
    *choices += 1;
    Node::Choice(Choice {
        key,
        name: String::new(),
        kind: ChoiceKind::RoundRobin,
        labels: (0..members.len()).map(|index| index.to_string()).collect(),
        members,
        static_eligible: None,
    })
}
