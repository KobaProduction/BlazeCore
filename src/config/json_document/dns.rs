use super::*;
use crate::config::dns::{DnsRole, GroupPolicy};

impl Dns {
    fn policies(&self) -> Result<BTreeMap<String, GroupPolicy>, String> {
        let mut policies = BTreeMap::<String, GroupPolicy>::new();
        for (binding, role) in [
            (&self.direct, DnsRole::Direct),
            (&self.proxy, DnsRole::Proxy),
            (&self.routing, DnsRole::Routing),
            (&self.proxy_bootstrap, DnsRole::ProxyBootstrap),
        ] {
            let Some(name) = binding else { continue };
            if !self.groups.contains_key(name) {
                return Err(format!("unknown DNS group '{name}' for {role:?}"));
            }
            policies.entry(name.clone()).or_default().roles.push(role);
        }
        Ok(policies)
    }

    pub(super) fn configure(&self, config: &mut Option<crate::config::DnsConfig>) {
        if let Some(binding) = config {
            binding.policy = self.policy(GroupPolicy::default());
        }
    }

    fn policy(&self, mut policy: GroupPolicy) -> GroupPolicy {
        policy.disable_fallback = self.disable_fallback;
        policy.disable_fallback_if_match = self.disable_fallback_if_match;
        policy.enable_parallel_query = self.enable_parallel_query;
        policy
    }
}

impl Lowerer<'_> {
    fn configure_inbounds(&mut self, dns: &Dns) {
        for (config, _) in &mut self.configs {
            match config {
                Config::Server(server) => dns.configure(&mut server.dns),
                Config::TunServer(tun) => dns.configure(&mut tun.dns),
                _ => {}
            }
        }
    }
    pub(super) fn lower_dns_groups(&mut self, dns: &mut Dns) -> Result<(), String> {
        self.configure_inbounds(dns);
        let mut policies = dns.policies()?;
        for (name, value) in std::mem::take(&mut dns.groups) {
            let path = child("/dns/groups", &name);
            let mut fields = object(value, &path)?;
            reject_fields(&fields, &["dns_servers", "dns_server"], &path)?;
            rename_field(&mut fields, "servers", "dns_servers", &path)?;
            let roles = policies.remove(&name).unwrap_or_default();
            insert_field(&mut fields, "dns_group", Value::String(name), &path)?;
            let mut group: crate::config::DnsConfigGroup = decode(Value::Object(fields), &path)?;
            group.policy = dns.policy(roles);
            self.emit(Config::DnsConfigGroup(group), &path);
        }
        Ok(())
    }
}
