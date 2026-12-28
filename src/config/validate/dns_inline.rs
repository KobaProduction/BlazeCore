use super::*;
use std::io;

struct Inline<'a> {
    groups: &'a mut HashMap<String, DnsConfigGroup>,
    counter: u32,
    defaults: HashSet<String>,
    #[cfg(any(unix, windows))]
    wireguard_ids: HashSet<String>,
}

pub(super) fn extract_inbound_dns(
    servers: &mut [ServerConfig],
    tunnels: &mut [TunConfig],
    default: &mut Option<DnsConfig>,
    groups: &mut HashMap<String, DnsConfigGroup>,
) -> io::Result<HashSet<String>> {
    let mut inline = Inline::new(groups);
    for server in &mut *servers {
        let identity = inline.server_identity(server)?;
        inline.extract(&mut server.dns, &identity)?;
    }
    for tun in &mut *tunnels {
        let name = tun.device_name.as_deref().unwrap_or("default");
        let identity = format!("tun:{}", URL_SAFE_NO_PAD.encode(name));
        inline.extract(&mut tun.dns, &identity)?;
    }
    // Normalize defaults last to preserve inline numbering and a shared persisted pool.
    inline.extract(default, "global_settings")?;
    inherit_default(servers, tunnels, default);
    Ok(inline.defaults)
}

fn inherit_default(
    servers: &mut [ServerConfig],
    tunnels: &mut [TunConfig],
    default: &Option<DnsConfig>,
) {
    let dns = servers
        .iter_mut()
        .map(|s| &mut s.dns)
        .chain(tunnels.iter_mut().map(|t| &mut t.dns));
    for field in dns {
        if field.is_none() {
            field.clone_from(default);
        }
    }
}

impl<'a> Inline<'a> {
    fn new(groups: &'a mut HashMap<String, DnsConfigGroup>) -> Self {
        Self {
            groups,
            counter: 0,
            defaults: HashSet::new(),
            #[cfg(any(unix, windows))]
            wireguard_ids: HashSet::new(),
        }
    }

    fn server_identity(&mut self, config: &ServerConfig) -> io::Result<String> {
        #[cfg(any(unix, windows))]
        if let ServerProxyConfig::Wireguard(protocol) = &config.protocol {
            let id = protocol.server_id();
            if !self.wireguard_ids.insert(id.clone()) {
                return Err(crate::config::types::wireguard::invalid(
                    "duplicate WireGuard server identity; set a distinct wireguard_name for each server",
                ));
            }
            return Ok(format!("wireguard:{id}"));
        }
        let bind = bind_identity(&config.bind_location, config.name.as_deref());
        Ok(format!("server:{:?}:{bind}", config.transport))
    }

    fn extract(&mut self, dns: &mut Option<DnsConfig>, identity: &str) -> io::Result<()> {
        let Some(config) = dns else { return Ok(()) };
        if config.fake_ip.is_none() && config.hosts.is_empty() {
            if config.servers.is_empty() {
                config.servers = NoneOrSome::None;
                return Ok(());
            }
            if matches!(&config.servers,NoneOrSome::One(spec) if spec.as_group_ref().is_some()) {
                return Ok(());
            }
        }
        let name = self.name(config, identity)?;
        self.insert(config, name);
        Ok(())
    }

    fn name(&mut self, config: &DnsConfig, identity: &str) -> io::Result<String> {
        let name = if config.fake_ip.is_some() {
            format!("__inline_fake_dns:{identity}")
        } else {
            format!("__inline_dns_{}", self.counter)
        };
        self.counter += 1;
        if self.groups.contains_key(&name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ambiguous private DNS context identity; use a named DNS group",
            ));
        }
        Ok(name)
    }

    fn insert(&mut self, config: &mut DnsConfig, name: String) {
        let reference = NoneOrSome::One(DnsServerSpec::Simple(name.clone()));
        let mut servers = std::mem::replace(&mut config.servers, reference);
        if servers.is_empty() {
            self.defaults.insert(name.clone());
            servers = NoneOrSome::One(DnsServerSpec::Simple("system".into()));
        }
        let group = DnsConfigGroup {
            policy: config.policy.clone(),
            hosts: std::mem::take(&mut config.hosts),
            fake_ip: config.fake_ip.take(),
            dns_group: name.clone(),
            dns_servers: servers,
        };
        self.groups.insert(name, group);
    }
}

fn bind_identity(location: &BindLocation, name: Option<&str>) -> String {
    match location {
        BindLocation::Path(path) => format!(
            "path:{}",
            URL_SAFE_NO_PAD.encode(path.as_os_str().as_encoded_bytes())
        ),
        BindLocation::Address(_) => {
            format!("address:{}", URL_SAFE_NO_PAD.encode(location.to_string()))
        }
        BindLocation::Internal { owner } => format!(
            "internal:{}:{}",
            URL_SAFE_NO_PAD.encode(owner),
            URL_SAFE_NO_PAD.encode(name.unwrap_or_default())
        ),
        BindLocation::Unspecified {} => "no-listener".into(),
    }
}

pub(super) fn validate_dns_group_ref(
    dns: &Option<DnsConfig>,
    names: &HashSet<&str>,
    context: &str,
) -> io::Result<()> {
    let Some(config) = dns else { return Ok(()) };
    if config.servers.is_empty() {
        return Ok(());
    }
    if let NoneOrSome::One(spec) = &config.servers
        && let Some(name) = spec.as_group_ref()
    {
        if !names.contains(name) {
            return Err(io::Error::other(format!(
                "unknown dns_group in {context}: '{name}'"
            )));
        }
        return Ok(());
    }
    Err(io::Error::other(
        "DNS servers should be a single group reference after extraction",
    ))
}
