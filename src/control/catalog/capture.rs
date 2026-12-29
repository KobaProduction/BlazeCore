use super::super::url_test::AutomaticGroups;
use super::*;
use crate::config::{ClientConfigGroup, RuleConfig};
struct Capture {
    nodes: IndexMap<String, CatalogEntry<DraftLeaf>>,
    names: std::collections::HashSet<String>,
    empty: Arc<SelectionView>,
    definitions: SelectorDefinitions,
    automatic: AutomaticGroups,
}

fn enabled(config: &Config) -> bool {
    match config {
        Config::ClashApi(_) | Config::CacheFile(_) => true,
        Config::TunServer(tun) => tun.icmp_probe.is_some(),
        Config::ClientConfigGroup(group) => group.group_type != GroupType::RoundRobin,
        _ => false,
    }
}
fn check_defaults(configs: &[Config]) -> io::Result<()> {
    for config in configs.iter() {
        if let Config::ClientConfigGroup(group) = config
            && group.group_type != GroupType::Selector
            && group.default.is_some()
        {
            return Err(invalid("default is only valid for selector groups"));
        }
    }
    Ok(())
}

impl CatalogDraft {
    pub(crate) fn capture_for(configs: &mut [Config], embedded: bool) -> io::Result<Option<Self>> {
        check_defaults(configs)?;
        if !embedded && !configs.iter().any(enabled) {
            return Ok(None);
        }
        let mut capture = Capture::new();
        for (index, config) in configs.iter_mut().enumerate() {
            capture.reserve(index, config)?;
            capture.visit(index, config)?;
        }
        for config in configs.iter() {
            if let Config::ClientConfigGroup(group) = config {
                capture.populate(group)?;
            }
        }
        capture.finish(configs).map(Some)
    }
}

impl Capture {
    fn new() -> Self {
        let empty = Arc::<SelectionView>::default();
        let mut nodes = IndexMap::new();
        nodes.insert(
            "DIRECT".into(),
            CatalogEntry::Leaf(Box::new(DraftLeaf::Source(ClientConfig::default()))),
        );
        nodes.insert("REJECT".into(), CatalogEntry::Reject);
        let names = std::collections::HashSet::from([
            "DIRECT".to_owned(),
            "REJECT".to_owned(),
            "GLOBAL".to_owned(),
        ]);
        Self {
            nodes,
            names,
            empty,
            definitions: SelectorDefinitions::new(),
            automatic: AutomaticGroups::default(),
        }
    }
    fn claim(&mut self, name: &str) -> io::Result<()> {
        if !valid_name(name) || !self.names.insert(name.to_owned()) {
            return Err(invalid(format!(
                "invalid or duplicate control name: {name}"
            )));
        }
        Ok(())
    }
    fn reserve_group(&mut self, index: usize, group: &mut ClientConfigGroup) -> io::Result<()> {
        self.claim(&group.client_group)?;
        for (ordinal, member) in group.client_chains.iter_mut().enumerate() {
            self.reserve_member(index, ordinal, member, &group.group_type)?;
        }
        // Reserve source order before populating members in the second pass.
        self.nodes.insert(
            group.client_group.clone(),
            CatalogEntry::Group {
                members: Vec::new(),
                group_type: group.group_type.clone(),
            },
        );
        Ok(())
    }
    fn reserve_member(
        &mut self,
        index: usize,
        ordinal: usize,
        member: &mut ClientGroupMember,
        kind: &GroupType,
    ) -> io::Result<()> {
        if *kind == GroupType::Selector && member.explicit_name().is_none() {
            return Err(invalid("inline selector members require explicit names"));
        }
        if let ClientGroupMember::Chain { name, .. } = member {
            let name = name.get_or_insert_with(|| format!("chain-{}-{}", index + 1, ordinal + 1));
            self.claim(name)?;
        }
        Ok(())
    }
    fn reserve(&mut self, index: usize, config: &mut Config) -> io::Result<()> {
        match config {
            Config::ClientConfigGroup(group) => self.reserve_group(index, group)?,
            Config::DirectOutbound(outbound) => {
                self.claim(&outbound.client_group)?;
                self.reserve_outbound(&outbound.client_chain)?;
            }
            Config::Server(server) => {
                let name = server
                    .name
                    .get_or_insert_with(|| format!("inbound-{}", index + 1));
                self.claim(name)?;
            }
            Config::TunServer(tun) => {
                let name = tun.name.get_or_insert_with(|| format!("tun-{}", index + 1));
                self.claim(name)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn reserve_outbound(&mut self, chain: &ConfigSelection<ClientConfig>) -> io::Result<()> {
        if let ConfigSelection::Config(client) = chain
            && let Some(name) = &client.name
        {
            self.claim(name)?;
        }
        Ok(())
    }
    fn visit(&mut self, index: usize, config: &mut Config) -> io::Result<()> {
        if matches!(config, Config::TunServer(tun) if tun.stack == crate::config::tun::TunStack::RawIp)
        {
            return Ok(());
        }
        let mut ordinal = 0;
        crate::config::client_visit::visit_source_configs(
            std::slice::from_mut(config),
            &mut |client| {
                ordinal += 1;
                self.client(client, index, ordinal)
            },
        )?;
        Ok(())
    }
    fn client(
        &mut self,
        client: &mut ClientConfig,
        index: usize,
        ordinal: usize,
    ) -> io::Result<()> {
        let name = client_name(client, index, ordinal);
        if name != "DIRECT" || client.name.is_some() {
            self.claim(&name)?;
        }
        client.control = Some(MemberOrigin {
            name: Arc::from(name.as_str()),
            path: Vec::new(),
            selection: self.empty.clone(),
        });
        if name != "DIRECT" {
            self.nodes.insert(
                name,
                CatalogEntry::Leaf(Box::new(DraftLeaf::Source(client.clone()))),
            );
        }
        Ok(())
    }
    fn populate(&mut self, group: &ClientConfigGroup) -> io::Result<()> {
        self.insert_chains(group);
        let members: Vec<_> = group
            .client_chains
            .iter()
            .map(|member| group_member_name(member).expect("catalog names assigned"))
            .collect();
        self.configure(group, &members)?;
        self.nodes.insert(
            group.client_group.clone(),
            CatalogEntry::Group {
                members,
                group_type: group.group_type.clone(),
            },
        );
        Ok(())
    }

    fn insert_chains(&mut self, group: &ClientConfigGroup) {
        for member in group.client_chains.iter() {
            if let ClientGroupMember::Chain {
                name: Some(name),
                chain,
            } = member
            {
                self.nodes
                    .insert(name.clone(), CatalogEntry::Chain(Box::new(chain.clone())));
            }
        }
    }
    fn configure(&mut self, group: &ClientConfigGroup, members: &[String]) -> io::Result<()> {
        match &group.group_type {
            GroupType::Selector => {
                self.definitions
                    .insert(group.client_group.clone(), selector(group, members));
            }
            GroupType::UrlTest(config) => {
                let mut config = config.clone();
                if let Some(fallback) = &mut config.fallback
                    && !members.contains(fallback)
                {
                    *fallback = api_group(fallback).to_owned();
                }
                self.automatic
                    .insert(group.client_group.clone(), config, members.to_vec())?;
            }
            GroupType::RoundRobin => {}
        }
        Ok(())
    }
    fn finish(self, configs: &mut [Config]) -> io::Result<CatalogDraft> {
        let nodes = self.nodes;
        let mut selection = SelectionOwner::new(None)?.prepare(self.definitions)?;
        let view = Arc::get_mut(&mut selection).unwrap();
        view.automatic = self.automatic;
        crate::config::client_visit::visit_source_configs(configs, &mut |client| {
            if let Some(origin) = &mut client.control {
                origin.selection = selection.clone();
            }
            Ok(())
        })?;
        crate::config::rule_visit::visit(configs, &mut describe, &mut |_| Ok(()))?;
        if nodes.len() > 16_384 {
            return Err(invalid("control catalog exceeds 16384 nodes"));
        }
        Ok(CatalogDraft { nodes, selection })
    }
}
fn selector(group: &ClientConfigGroup, members: &[String]) -> SelectorDefinition {
    SelectorDefinition {
        members: members.to_vec(),
        default: group.default.as_ref().map(|name| {
            if members.contains(name) {
                name.clone()
            } else {
                api_group(name).to_owned()
            }
        }),
    }
}
fn client_name(client: &ClientConfig, index: usize, ordinal: usize) -> String {
    client.name.clone().unwrap_or_else(|| {
        if client.protocol.is_direct()
            && client.address.is_unspecified()
            && client.bind_interface.is_unspecified()
        {
            "DIRECT".into()
        } else {
            format!("client-{}-{ordinal}", index + 1)
        }
    })
}
fn describe(rule: &mut RuleConfig) -> io::Result<()> {
    let mut diagnostic = rule.criteria.expression.clone();
    diagnostic.visit_sources(&mut |source| {
        // Delivery credentials are not part of a rule's diagnostic identity.
        source.url = None;
        source.download = None;
        Ok(())
    })?;
    let payload = bounded(serde_json::to_string(&diagnostic).map_err(io::Error::other)?);
    rule.criteria.description = Some(Arc::new(RuleDescription {
        payload,
        proxy: rule_target(&rule.action),
        context: None,
    }));
    Ok(())
}
