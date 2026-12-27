//! Configuration codecs and concrete leaf settings around the pure source compiler.
use super::pem::NamedPems;
use super::resolved::{ChainPlan, ChoicePlan, HopPlan, ResolvedClientChain, ResolvedClientConfig};
use super::{
    ClientChainHop, ClientConfig, ClientProxyConfig, ConfigSelection, GlobalLimits, GroupType,
};
use crate::option_util::OneOrSome;
use crate::xhttp::browser::Dialer;
use blazecore_application::compile_plan::{self, CompileError, LeafCompiler};
use blazecore_domain::graph::ChoiceKind;
use blazecore_domain::source_plan::{
    Chain, ExpandedGroups, Group, GroupKey, Leaf, MAX_NAMED_GROUP_NODES, Node, NodeBudget,
    PlanError, Program, Selection, SourceLeaf, SourceLeafId, Stage,
};
use std::collections::{BTreeMap, HashMap};
use std::io;

#[derive(Debug, Clone)]
pub(super) enum DraftClient {
    Pending(ClientConfig, bool),
    Ready(ClientBinding),
}

#[derive(Debug, Clone)]
pub(super) struct ClientBinding {
    client: ResolvedClientConfig,
    pem_bytes: usize,
}
impl DraftClient {
    fn origin_mut(&mut self) -> &mut Option<crate::control::catalog::MemberOrigin> {
        match self {
            Self::Pending(source, _) => &mut source.control,
            Self::Ready(binding) => &mut binding.client.control,
        }
    }
    fn resolved(&self) -> &ResolvedClientConfig {
        match self {
            Self::Ready(binding) => &binding.client,
            _ => unreachable!("settings were lowered"),
        }
    }
    fn resolved_mut(&mut self) -> &mut ResolvedClientConfig {
        match self {
            Self::Ready(binding) => &mut binding.client,
            _ => unreachable!("settings were lowered"),
        }
    }
}
pub(super) struct Groups {
    plans: ExpandedGroups,
    leaves: Box<[Option<DraftClient>]>,
    browser: Dialer,
    kinds: HashMap<String, GroupType>,
    pub(super) profiled_direct: super::profiled_direct::Outbounds,
    pub(super) anti_dpi_profiles: BTreeMap<String, super::AntiDpiProfileConfig>,
}
#[cfg(test)]
impl Default for Groups {
    fn default() -> Self {
        Self {
            plans: ExpandedGroups::validate(HashMap::new()).unwrap(),
            leaves: Vec::new().into_boxed_slice(),
            kinds: HashMap::new(),
            browser: Dialer::Native,
            profiled_direct: Default::default(),
            anti_dpi_profiles: Default::default(),
        }
    }
}
impl Groups {
    #[cfg(test)]
    pub(super) fn from_ready_client(name: &str, client: ResolvedClientConfig) -> Self {
        let metrics = blazecore_domain::source_plan::leaf_metrics(&client);
        let key = GroupKey(name.into());
        let plans = ExpandedGroups::validate(HashMap::from([(
            key.clone(),
            Node::Leaf(Leaf::ready(SourceLeafId(0), metrics)),
        )]))
        .unwrap();
        Self {
            plans,
            leaves: vec![Some(DraftClient::Ready(ClientBinding {
                client,
                pem_bytes: 0,
            }))]
            .into_boxed_slice(),
            kinds: HashMap::from([(key.0, GroupType::RoundRobin)]),
            browser: Dialer::Native,
            profiled_direct: Default::default(),
            anti_dpi_profiles: Default::default(),
        }
    }
    #[cfg(unix)]
    pub(super) fn direct(browser: &Dialer) -> Self {
        let key = GroupKey("direct".into());
        let plans = ExpandedGroups::validate(HashMap::from([(
            key.clone(),
            Node::Leaf(Leaf::new(SourceLeafId(0), None)),
        )]))
        .unwrap();
        Self {
            plans,
            leaves: vec![Some(DraftClient::Ready(ClientBinding {
                client: ResolvedClientConfig::default(),
                pem_bytes: 0,
            }))]
            .into_boxed_slice(),
            browser: browser.clone(),
            kinds: HashMap::from([(key.0, GroupType::RoundRobin)]),
            profiled_direct: Default::default(),
            anti_dpi_profiles: Default::default(),
        }
    }
    pub(super) fn contains_group(&self, name: &str) -> bool {
        self.kinds.contains_key(name)
    }
    pub(super) fn visit_clients(&self, visit: &mut impl FnMut(&ResolvedClientConfig)) {
        for node in self.plans.plans().values() {
            visit_keys(node, &mut |id| {
                visit(self.leaves[id.0].as_ref().unwrap().resolved())
            });
        }
    }
    pub(super) fn validate_browser_probes(&self, api_enabled: bool) -> io::Result<()> {
        if !self.browser.enabled() {
            return Ok(());
        }
        let probes = self.plans.plans().iter().filter(|(name, _)| {
            api_enabled || matches!(self.kinds.get(&name.0), Some(GroupType::UrlTest(_)))
        });
        for (_, node) in probes {
            blazecore_domain::source_plan::visit_node_positions(
                std::iter::once(node),
                0,
                &mut |leaf, offset| {
                    let client = self.leaves[leaf.value.0].as_ref().unwrap().resolved();
                    super::composition::validate_browser_client(client, offset)
                },
            )?;
        }
        Ok(())
    }
    pub(super) fn visit_named_clients(
        &mut self,
        visit: &mut impl FnMut(&mut ResolvedClientConfig) -> io::Result<()>,
    ) -> io::Result<()> {
        let empty = ExpandedGroups::validate(HashMap::new()).unwrap();
        let mut plans = std::mem::replace(&mut self.plans, empty).into_plans();
        let result = {
            let mut sorted: Vec<_> = plans.iter_mut().collect();
            sorted.sort_by(|(a, _), (b, _)| a.0.cmp(&b.0));
            sorted
                .into_iter()
                .try_for_each(|(_, node)| refresh_named_bindings(node, &mut self.leaves, visit))
        };
        match ExpandedGroups::validate(plans) {
            Ok(plans) => self.plans = plans,
            Err(error) => return result.and(Err(plan_error(error))),
        }
        result
    }
}
fn refresh_named_bindings(
    node: &mut Node<SourceLeafId>,
    leaves: &mut [Option<DraftClient>],
    visit: &mut impl FnMut(&mut ResolvedClientConfig) -> io::Result<()>,
) -> io::Result<()> {
    match node {
        Node::Leaf(leaf) => {
            let id = leaf.value;
            let client = leaves[id.0].as_mut().unwrap().resolved_mut();
            let result = visit(client);
            // A normalizer may consume carrier wrappers; retain the updated shape only.
            let metrics = blazecore_domain::source_plan::leaf_metrics(client);
            *leaf = Leaf::ready(id, metrics);
            result
        }
        Node::Choice(choice) => {
            for chain in &mut choice.members {
                for node in &mut chain.stages {
                    refresh_named_bindings(node, leaves, visit)?;
                }
            }
            Ok(())
        }
    }
}
fn visit_keys(node: &Node<SourceLeafId>, visit: &mut impl FnMut(SourceLeafId)) {
    match node {
        Node::Leaf(leaf) => visit(leaf.value),
        Node::Choice(choice) => {
            for chain in &choice.members {
                for node in &chain.stages {
                    visit_keys(node, visit);
                }
            }
        }
    }
}
#[derive(Default)]
struct Catalog<'a> {
    base: &'a [Option<DraftClient>],
    local: Vec<Option<DraftClient>>,
    free: Vec<usize>,
}
impl Catalog<'_> {
    fn insert(&mut self, client: DraftClient) -> SourceLeafId {
        if let Some(index) = self.free.pop() {
            assert!(
                self.local[index].is_none(),
                "only consumed local keys can be reused"
            );
            self.local[index] = Some(client);
            return SourceLeafId(self.base.len() + index);
        }
        let id = SourceLeafId(self.base.len() + self.local.len());
        self.local.push(Some(client));
        id
    }
    fn get(&self, id: SourceLeafId) -> &DraftClient {
        let value = if id.0 < self.base.len() {
            &self.base[id.0]
        } else {
            &self.local[id.0 - self.base.len()]
        };
        value.as_ref().expect("live compiler leaf key")
    }
    fn get_mut(&mut self, id: SourceLeafId) -> &mut DraftClient {
        self.local[id.0 - self.base.len()]
            .as_mut()
            .expect("owned compiler leaf key")
    }
    fn take(&mut self, id: SourceLeafId) -> DraftClient {
        let index =
            id.0.checked_sub(self.base.len())
                .expect("base group keys are immutable");
        let client = self.local[index]
            .take()
            .expect("owned compiler leaf key is consumed once");
        self.free.push(index);
        client
    }
}
struct Compiler<'a> {
    catalog: Catalog<'a>,
    kinds: &'a HashMap<String, GroupType>,
    pems: &'a NamedPems,
    limits: GlobalLimits,
    browser: &'a Dialer,
}
impl LeafCompiler for Compiler<'_> {
    type Prepared = DraftClient;
    type Binding = ClientBinding;
    type Error = io::Error;
    fn prepare(&mut self, id: SourceLeafId) -> io::Result<DraftClient> {
        match self.catalog.take(id) {
            DraftClient::Ready(client) => Ok(DraftClient::Ready(client)),
            DraftClient::Pending(source, has_carrier) => {
                super::validate::prepare_client_config(source, has_carrier)
                    .map(|source| DraftClient::Pending(source, has_carrier))
            }
        }
    }
    fn finish(
        &mut self,
        prepared: DraftClient,
        carrier: Option<Chain<ClientBinding>>,
    ) -> io::Result<ClientBinding> {
        match prepared {
            DraftClient::Ready(binding) => Ok(binding),
            DraftClient::Pending(source, _) => {
                let mut pem_bytes = 0;
                let carrier = carrier.map(|chain| encode_chain(chain, self.kinds, &mut pem_bytes));
                let remaining = self.pems.expansion_remaining();
                let client = super::validate::finish_client_config(
                    source,
                    carrier,
                    self.pems,
                    self.limits,
                    self.browser,
                )?;
                pem_bytes += remaining - self.pems.expansion_remaining();
                Ok(ClientBinding { client, pem_bytes })
            }
        }
    }
    fn fork(&mut self, id: SourceLeafId) -> io::Result<SourceLeafId> {
        if self.catalog.free.is_empty() && self.catalog.local.len() >= MAX_NAMED_GROUP_NODES {
            return Err(plan_error(PlanError::NamedGroupNodeLimit));
        }
        let client = self.catalog.get(id);
        if let DraftClient::Ready(binding) = client {
            self.pems.charge_expansion(binding.pem_bytes)?;
        }
        let client = client.clone();
        Ok(self.catalog.insert(client))
    }
    fn ready(&mut self, binding: ClientBinding) -> SourceLeafId {
        self.catalog.insert(DraftClient::Ready(binding))
    }
    fn position(&mut self, id: SourceLeafId, offset: usize) -> io::Result<()> {
        match self.catalog.get(id) {
            DraftClient::Ready(binding) => {
                super::composition::validate_position(&binding.client, offset)
            }
            DraftClient::Pending(source, _) => {
                super::composition::validate_source_position(source, offset)
            }
        }
    }
    fn prepend_origin(&mut self, id: SourceLeafId, group: &str, member: &str) {
        if let Some(origin) = self.catalog.get_mut(id).origin_mut() {
            origin.path.insert(0, (group.to_owned(), member.to_owned()));
        }
    }
}

mod codec;
mod named;
use codec::{decode_chain, encode_chain};
pub(super) use named::compile_groups;

pub(super) fn compile_chain(
    hops: OneOrSome<ClientChainHop>,
    groups: &Groups,
    pems: &NamedPems,
    limits: GlobalLimits,
) -> io::Result<ResolvedClientChain> {
    compile_chain_with_budget(hops, groups, pems, limits, &mut NodeBudget::default())
}

pub(super) fn compile_chain_with_budget(
    hops: OneOrSome<ClientChainHop>,
    groups: &Groups,
    pems: &NamedPems,
    limits: GlobalLimits,
    budget: &mut NodeBudget,
) -> io::Result<ResolvedClientChain> {
    let chain = lower_chain(hops, groups, pems, limits, budget)?;
    if groups.browser.enabled() {
        super::composition::validate_browser_chain(&chain)?;
    }
    Ok(chain)
}

fn lower_chain(
    hops: OneOrSome<ClientChainHop>,
    groups: &Groups,
    pems: &NamedPems,
    limits: GlobalLimits,
    budget: &mut NodeBudget,
) -> io::Result<ResolvedClientChain> {
    let mut compiler = Compiler {
        catalog: Catalog {
            base: &groups.leaves,
            local: Vec::new(),
            free: Vec::new(),
        },
        kinds: &groups.kinds,
        pems,
        limits,
        browser: &groups.browser,
    };
    let program = decode_chain(hops, &mut compiler.catalog);
    let expanded = compile_plan::expand(program, groups.plans.plans(), budget, &mut compiler, true);
    #[cfg(test)]
    CLONED_NODES.with(|count| count.set(count.get() + budget.cloned_nodes()));
    let expanded = expanded.map_err(compile_error)?;
    let lowered = compile_plan::lower(expanded, &mut compiler)?;
    Ok(encode_chain(lowered, &groups.kinds, &mut 0))
}
pub(super) fn compile_client(
    client: ClientConfig,
    groups: &Groups,
    pems: &NamedPems,
    limits: GlobalLimits,
) -> io::Result<ResolvedClientConfig> {
    let chain = lower_chain(
        OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(client))),
        groups,
        pems,
        limits,
        &mut NodeBudget::default(),
    )?;
    let OneOrSome::One(HopPlan::Single(client)) = chain.hops else {
        unreachable!("single inline client")
    };
    Ok(client)
}
pub(super) fn plan_error(error: PlanError) -> io::Error {
    let message = match error {
        PlanError::EmptyChain => "chain cannot be empty".into(),
        PlanError::InvalidChoice => "choice requires nonempty, labeled members".into(),
        PlanError::DepthLimit => "client composition exceeds 64 levels".into(),
        PlanError::NodeLimit => "client composition exceeds 16384 nodes".into(),
        PlanError::NamedGroupNodeLimit => "combined named client groups exceed 65536 nodes".into(),
        PlanError::DnsClientNodeLimit => "combined DNS client chains exceed 65536 nodes".into(),
        PlanError::NodeOrHopLimit => "client composition exceeds 16384 nodes or 64 hops".into(),
        PlanError::UnknownGroup(key) => format!("Unknown client group: {}", key.0),
        PlanError::UnknownDependency { group, dependency } => format!(
            "Client group '{}' references unknown group '{}'",
            group.0, dependency.0
        ),
        PlanError::Cycle(keys) => cycle_message(keys),
    };
    super::composition::invalid(message)
}

fn cycle_message(keys: Vec<GroupKey>) -> String {
    let path = keys
        .into_iter()
        .map(|key| key.0)
        .collect::<Vec<_>>()
        .join(", ");
    format!("Circular dependency detected in client groups: {path}")
}
fn compile_error(error: CompileError<io::Error>) -> io::Error {
    match error {
        CompileError::Plan(error) => plan_error(error),
        CompileError::Leaf(error) => error,
    }
}
#[cfg(test)]
thread_local! {
    pub(super) static CLONED_NODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests;
