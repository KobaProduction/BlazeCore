use std::io;
use std::sync::Arc;

use indexmap::IndexMap;

use super::selection::{SelectionOwner, SelectionView, SelectorDefinition, SelectorDefinitions};
use super::store::valid_name;
use crate::config::resolved::{
    ResolvedClientChain, ResolvedClientChoice, ResolvedClientConfig, ResolvedClientHop,
    ResolvedClientProxyConfig,
};
use crate::config::{
    ClientChain, ClientChainHop, ClientConfig, ClientGroupMember, Config, ConfigSelection,
    GroupType, RuleActionConfig,
};

#[derive(Debug)]
pub(crate) struct RouteCapacity;

impl std::fmt::Display for RouteCapacity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("probe route exceeds composition limits")
    }
}

impl std::error::Error for RouteCapacity {}

#[derive(Debug, Clone)]
pub struct MemberOrigin {
    pub name: Arc<str>,
    pub path: Vec<(String, String)>,
    pub selection: Arc<SelectionView>,
}

impl MemberOrigin {
    fn manages(&self, group: &str) -> bool {
        self.selection.definitions().contains_key(group)
            || self.selection.automatic.0.contains_key(group)
    }

    pub(crate) fn policy_path(&self) -> Vec<(String, String)> {
        self.path
            .iter()
            .filter(|(group, _)| self.manages(group))
            .cloned()
            .collect()
    }

    pub fn chains(&self, shared_groups: usize) -> impl Iterator<Item = String> + '_ {
        std::iter::once(self.name.to_string()).chain(
            self.path[shared_groups..]
                .iter()
                .rev()
                .map(|(group, _)| group.clone()),
        )
    }
}

pub fn chain_selection_key(chains: &[ResolvedClientChain]) -> Vec<Vec<(String, String)>> {
    chains
        .iter()
        .flat_map(|chain| chain.hops.iter())
        .flat_map(crate::config::composition::clients)
        .flat_map(crate::config::resolved_visit::client_tree)
        .map(|client| {
            client
                .control
                .as_ref()
                .map(MemberOrigin::policy_path)
                .unwrap_or_default()
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct RuleDescription {
    pub payload: String,
    pub proxy: String,
    pub context: Option<Arc<super::flows::FlowContext>>,
}

#[derive(Debug, Clone)]
pub enum CatalogEntry<C> {
    Group {
        members: Vec<String>,
        group_type: GroupType,
    },
    Leaf(Box<C>),
    Chain(Box<ClientChain>),
    Reject,
}

#[derive(Debug)]
pub struct CatalogRecord<C> {
    pub nodes: IndexMap<String, CatalogEntry<C>>,
    pub selection: Arc<SelectionView>,
}

pub type CatalogNode = CatalogEntry<ResolvedClientConfig>;
pub type Catalog = CatalogRecord<ResolvedClientConfig>;
pub(crate) type CatalogDraft = CatalogRecord<DraftLeaf>;

#[derive(Debug, Clone)]
pub(crate) enum DraftLeaf {
    Source(ClientConfig),
    Resolved(ResolvedClientConfig),
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub fn api_group(name: &str) -> &str {
    if name == "direct" { "DIRECT" } else { name }
}

fn member_name(member: &ConfigSelection<ClientConfig>) -> String {
    match member {
        ConfigSelection::GroupName(name) => api_group(name).to_owned(),
        ConfigSelection::Config(client) => client
            .control
            .as_ref()
            .map(|c| c.name.to_string())
            .unwrap_or_else(|| "DIRECT".into()),
    }
}

pub(crate) fn hop_target(hop: &ClientChainHop) -> String {
    match hop {
        ClientChainHop::Single(member) => member_name(member),
        ClientChainHop::Pool(members) => format!(
            "pool[{}]",
            members
                .iter()
                .map(member_name)
                .collect::<Vec<_>>()
                .join(" | ")
        ),
    }
}

pub(crate) fn group_member_name(member: &ClientGroupMember) -> Option<String> {
    match member {
        ClientGroupMember::Client(ConfigSelection::GroupName(name)) => {
            Some(api_group(name).to_owned())
        }
        ClientGroupMember::Client(ConfigSelection::Config(client)) => client
            .control
            .as_ref()
            .map(|origin| origin.name.to_string())
            .or_else(|| client.name.clone()),
        ClientGroupMember::Chain { name, .. } => name.clone(),
    }
}

pub fn bounded(mut value: String) -> String {
    if value.len() > 4096 {
        value.truncate(value.floor_char_boundary(4093));
        value.push_str("...");
    }
    value
}
fn chain_target(chain: &ClientChain) -> String {
    let hops: Vec<_> = chain.hops.iter().map(hop_target).collect();
    if hops.len() == 1 {
        hops[0].clone()
    } else {
        format!("chain[{}]", hops.join(" -> "))
    }
}
impl CatalogEntry<DraftLeaf> {
    fn resolve(
        self,
        selection: &Arc<SelectionView>,
        resolve: &mut impl FnMut(ClientConfig) -> io::Result<ResolvedClientConfig>,
    ) -> io::Result<CatalogNode> {
        Ok(match self {
            CatalogEntry::Group {
                members,
                group_type,
            } => CatalogEntry::Group {
                members,
                group_type,
            },
            CatalogEntry::Chain(chain) => CatalogEntry::Chain(chain),
            CatalogEntry::Reject => CatalogEntry::Reject,
            CatalogEntry::Leaf(client) => {
                CatalogEntry::Leaf(Box::new(client.resolve(selection, resolve)?))
            }
        })
    }
}
impl DraftLeaf {
    fn resolve(
        self,
        selection: &Arc<SelectionView>,
        resolve: &mut impl FnMut(ClientConfig) -> io::Result<ResolvedClientConfig>,
    ) -> io::Result<ResolvedClientConfig> {
        match self {
            DraftLeaf::Resolved(client) => Ok(client),
            DraftLeaf::Source(mut client) => {
                crate::config::client_visit::visit_source_client(&mut client, &mut |client| {
                    if let Some(origin) = &mut client.control {
                        origin.selection = selection.clone();
                    }
                    Ok(())
                })?;
                resolve(client)
            }
        }
    }
}
fn rule_target(action: &RuleActionConfig) -> String {
    let RuleActionConfig::Allow { client_chains, .. } = action else {
        return "REJECT".into();
    };
    if client_chains.is_empty() {
        return "DIRECT".into();
    }
    let chains: Vec<_> = client_chains.iter().map(chain_target).collect();
    bounded(if chains.len() == 1 {
        chains[0].clone()
    } else {
        format!("routes[{}]", chains.join(" | "))
    })
}

impl CatalogDraft {
    #[cfg(test)]
    pub fn capture(configs: &mut [Config]) -> io::Result<Option<Self>> {
        Self::capture_for(configs, false)
    }

    pub(crate) fn update_client(&mut self, client: &ResolvedClientConfig) {
        if let Some(origin) = &client.control
            && let Some(CatalogEntry::Leaf(leaf)) = self.nodes.get_mut(origin.name.as_ref())
        {
            let mut client = client.clone();
            if let Some(origin) = &mut client.control {
                origin.path.clear();
            }
            **leaf = DraftLeaf::Resolved(client);
        }
    }

    pub(crate) fn finish(
        self,
        mut resolve: impl FnMut(ClientConfig) -> io::Result<ResolvedClientConfig>,
    ) -> io::Result<Catalog> {
        let nodes = self
            .nodes
            .into_iter()
            .map(|(name, node)| Ok((name, node.resolve(&self.selection, &mut resolve)?)))
            .collect::<io::Result<_>>()?;
        Ok(Catalog {
            nodes,
            selection: self.selection,
        })
    }
}

impl Catalog {
    pub fn update_client(&mut self, client: &ResolvedClientConfig) {
        if let Some(origin) = &client.control
            && let Some(CatalogNode::Leaf(config)) = self.nodes.get_mut(origin.name.as_ref())
        {
            **config = client.clone();
            if let Some(origin) = &mut config.control {
                origin.path.clear();
            }
        }
    }
}

pub fn protocol_type(protocol: &ResolvedClientProxyConfig) -> &str {
    match protocol {
        ResolvedClientProxyConfig::Tls(config) => protocol_type(&config.protocol),
        ResolvedClientProxyConfig::Reality { protocol, .. }
        | ResolvedClientProxyConfig::ShadowTls { protocol, .. } => protocol_type(protocol),
        ResolvedClientProxyConfig::Websocket(config) => protocol_type(&config.protocol),
        ResolvedClientProxyConfig::SudokuMask(config) => protocol_type(&config.protocol),
        ResolvedClientProxyConfig::Xhttp(config) => protocol_type(&config.protocol),
        ResolvedClientProxyConfig::Socks { .. } => "Socks5",
        ResolvedClientProxyConfig::Vless { .. } => "VLESS",
        ResolvedClientProxyConfig::Vmess { .. } => "Vmess",
        other => other.protocol_name(),
    }
}

mod capture;
mod route;
#[cfg(test)]
mod tests;
