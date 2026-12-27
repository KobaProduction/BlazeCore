use super::*;
use crate::config::{
    ClientGroupMember, ControlConfig, DirectOutboundConfig, GlobalSettings, GroupType, NamedPem,
};
use crate::control::catalog::CatalogDraft;
use std::io::{self, Error, ErrorKind};

type ClientGroups = HashMap<String, (GroupType, OneOrSome<ClientGroupMember>)>;
pub(super) type RuleGroups = HashMap<String, Vec<RuleConfig>>;

#[derive(Default)]
pub(super) struct Inputs {
    pub control: ControlConfig,
    pub globals: Option<GlobalSettings>,
    pub clients: ClientGroups,
    pub direct: Vec<DirectOutboundConfig>,
    pub rules: RuleGroups,
    pub servers: Vec<ServerConfig>,
    pub tunnels: Vec<TunConfig>,
    pub pems: NamedPems,
    pub dns: HashMap<String, DnsConfigGroup>,
}

impl Inputs {
    pub(super) fn collect(
        configs: Vec<Config>,
        catalog: Option<&CatalogDraft>,
    ) -> io::Result<Self> {
        let mut inputs = Self::default();
        inputs.builtins(catalog);
        for config in configs {
            inputs.insert(config)?;
        }
        validate_managed_inbounds(&inputs.control, &inputs.servers)?;
        Ok(inputs)
    }

    fn builtins(&mut self, catalog: Option<&CatalogDraft>) {
        let direct = ClientGroupMember::Client(ConfigSelection::Config(direct_client(catalog)));
        self.clients.insert(
            "direct".into(),
            (GroupType::RoundRobin, OneOrSome::One(direct)),
        );
        let allow = RuleActionConfig::Allow {
            override_address: None,
            client_chains: NoneOrSome::One(ClientChain::default()),
        };
        for (name, action) in [
            ("allow-all-direct", allow),
            ("block-all", RuleActionConfig::Block),
        ] {
            let rule = RuleConfig {
                criteria: Default::default(),
                action,
            };
            self.rules.insert(name.into(), vec![rule]);
        }
    }

    fn insert(&mut self, config: Config) -> io::Result<()> {
        match config {
            Config::GlobalSettings(settings) => self.settings(settings)?,
            Config::Server(server) => self.servers.push(server),
            Config::TunServer(tun) => self.tunnels.push(tun),
            Config::DirectOutbound(outbound) => self.direct.push(*outbound),
            Config::CertificateSource(_) | Config::RuleSourceGroup(_) => {}
            Config::ClientConfigGroup(group) => self.client(group)?,
            Config::RuleConfigGroup(group) => self.rule(group)?,
            Config::DnsConfigGroup(group) => self.dns_group(group)?,
            Config::NamedPem(pem) => self.pem(pem)?,
            other @ (Config::ClashApi(_) | Config::CacheFile(_)) => self.control_input(other)?,
        }
        Ok(())
    }

    fn control_input(&mut self, config: Config) -> io::Result<()> {
        match config {
            Config::ClashApi(api) => self.control.listeners.push(api),
            Config::CacheFile(cache) => self.cache(cache)?,
            _ => unreachable!("non-control input handled by insert"),
        }
        Ok(())
    }
    fn cache(&mut self, cache: crate::config::CacheFileConfig) -> io::Result<()> {
        unique(
            &mut self.control.cache_file_path,
            cache.cache_file_path,
            "cache_file_path",
        )
    }
    fn client(&mut self, group: crate::config::ClientConfigGroup) -> io::Result<()> {
        let members = (group.group_type, group.client_chains);
        insert_group(&mut self.clients, "client", group.client_group, members)
    }
    fn rule(&mut self, group: crate::config::types::groups::RuleConfigGroup) -> io::Result<()> {
        insert_group(
            &mut self.rules,
            "rule",
            group.rule_group,
            group.rules.into_vec(),
        )
    }
    fn dns_group(&mut self, group: DnsConfigGroup) -> io::Result<()> {
        insert_group(&mut self.dns, "dns", group.dns_group.clone(), group)
    }
    fn settings(&mut self, settings: GlobalSettings) -> io::Result<()> {
        unique(&mut self.globals, settings, "global_settings")?;
        let settings = self.globals.as_ref().expect("settings inserted");
        settings.limits.validate()?;
        if let Some(ntp) = &settings.ntp {
            ntp.validate()?;
        }
        Ok(())
    }

    fn pem(&mut self, pem: NamedPem) -> io::Result<()> {
        let data = match pem.source {
            PemSource::Data(data) => data,
            PemSource::Path(path) => return Err(unprepared_pem_path(&path)),
        };
        if self.pems.insert(pem.pem.clone(), data).is_some() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("named pem already exists: {}", pem.pem),
            ));
        }
        Ok(())
    }
}

fn unique<T>(slot: &mut Option<T>, value: T, name: &str) -> io::Result<()> {
    if slot.is_some() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{name} may only be specified once across all config files"),
        ));
    }
    *slot = Some(value);
    Ok(())
}

fn insert_group<T>(
    groups: &mut HashMap<String, T>,
    kind: &str,
    name: String,
    value: T,
) -> io::Result<()> {
    use std::collections::hash_map::Entry;
    match groups.entry(name) {
        Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
        Entry::Occupied(slot) => Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{kind} group already exists: {}", slot.key()),
        )),
    }
}
