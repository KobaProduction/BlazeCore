use super::{
    BTreeMap, Config, Lowerer, Map, Value, child, decode, insert_field, object, rename_field,
    take_fields,
};
use serde::Deserialize;
use serde_json::json;

const DIRECT_OPTIONS: &[&str] = &[
    "anti_dpi",
    "max_segment_size",
    "receive_window_clamp",
    "udp_dont_fragment",
    "udp_allow_ipv4_fragmentation",
    "udp_ipv4_option_padding_bytes",
    "udp_hop_limit",
    "udp_hop_limit_datagrams",
    "tcp_hop_limit",
    "tcp_user_timeout_ms",
    "tcp_notsent_lowat_bytes",
    "ip_family",
    "tcp_inspection_timeout_ms",
    "tcp_inspection_max_bytes",
    "tcp_reject_before_dial",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chain {
    chain: crate::config::ClientChain,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    url: String,
    #[serde(default = "probe_interval")]
    interval: u64,
    #[serde(default = "probe_timeout")]
    timeout: u64,
    #[serde(default = "probe_tolerance")]
    tolerance: u16,
    #[serde(default = "probe_lazy")]
    lazy: bool,
}

fn probe_interval() -> u64 {
    300
}
fn probe_timeout() -> u64 {
    5000
}
fn probe_tolerance() -> u16 {
    50
}
fn probe_lazy() -> bool {
    true
}

impl Lowerer<'_> {
    pub(super) fn lower_targets(
        &mut self,
        outbounds: BTreeMap<String, Value>,
        chains: BTreeMap<String, Value>,
        groups: BTreeMap<String, Value>,
        probes: BTreeMap<String, Value>,
    ) -> Result<(), String> {
        let probes = parse_probes(probes)?;
        self.lower_outbounds(outbounds)?;
        self.lower_chains(chains)?;
        self.lower_groups(groups, &probes)
    }

    fn lower_outbounds(&mut self, outbounds: BTreeMap<String, Value>) -> Result<(), String> {
        for (name, value) in outbounds {
            let path = child("/outbounds", &name);
            if name == "direct" && value == json!({"protocol": {"type": "direct"}}) {
                continue;
            }
            self.emit(lower_outbound(name, value, &path)?, &path);
        }
        Ok(())
    }

    fn lower_chains(&mut self, chains: BTreeMap<String, Value>) -> Result<(), String> {
        for (name, value) in chains {
            let path = child("/chains", &name);
            let Chain { chain } = decode(value, &path)?;
            self.emit(
                single_chain(
                    name,
                    crate::config::ClientGroupMember::Chain { name: None, chain },
                ),
                &path,
            );
        }
        Ok(())
    }

    fn lower_groups(
        &mut self,
        groups: BTreeMap<String, Value>,
        probes: &BTreeMap<String, Probe>,
    ) -> Result<(), String> {
        for (name, value) in groups {
            let path = child("/groups", &name);
            let mut fields = object(value, &path)?;
            apply_probe(&mut fields, probes, &path)?;
            insert_field(&mut fields, "client_group", Value::String(name), &path)?;
            self.emit(
                Config::ClientConfigGroup(decode(Value::Object(fields), &path)?),
                &path,
            );
        }
        Ok(())
    }
}

fn parse_probes(entries: BTreeMap<String, Value>) -> Result<BTreeMap<String, Probe>, String> {
    entries
        .into_iter()
        .map(|(name, value)| {
            let path = child("/probes", &name);
            let probe: Probe = decode(value, &path)?;
            crate::config::UrlTestConfig {
                url: probe.url.clone(),
                interval: probe.interval,
                timeout: probe.timeout,
                tolerance: probe.tolerance,
                lazy: probe.lazy,
            }
            .validate()
            .map_err(|_| format!("invalid_probe at {path}"))?;
            Ok((name, probe))
        })
        .collect()
}

fn apply_probe(
    fields: &mut Map<String, Value>,
    probes: &BTreeMap<String, Probe>,
    path: &str,
) -> Result<(), String> {
    let Some(value) = fields.remove("probe") else {
        return Ok(());
    };
    let probe_path = child(path, "probe");
    let probe = value
        .as_str()
        .and_then(|name| probes.get(name))
        .ok_or_else(|| format!("unknown_probe at {probe_path}"))?;
    if fields.get("type").and_then(Value::as_str) != Some("url-test") {
        return Err(format!("unexpected_probe at {probe_path}"));
    }
    insert_probe(fields, probe, path)
}

fn insert_probe(fields: &mut Map<String, Value>, probe: &Probe, path: &str) -> Result<(), String> {
    for (key, value) in [
        ("url", json!(probe.url)),
        ("interval", json!(probe.interval)),
        ("timeout", json!(probe.timeout)),
        ("tolerance", json!(probe.tolerance)),
        ("lazy", json!(probe.lazy)),
    ] {
        insert_field(fields, key, value, path)?;
    }
    Ok(())
}

fn check_server(fields: &Map<String, Value>, path: &str) -> Result<(), String> {
    if fields.contains_key("address") || fields.contains_key("name") {
        return Err(format!("invalid_outbound at {path}"));
    }
    let kind = fields
        .get("protocol")
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("expected_protocol_type at {path}/protocol/type"))?;
    match (kind, fields.contains_key("server")) {
        ("direct", true) => return Err(format!("unexpected_server at {path}/server")),
        ("direct", false) => {}
        (_, false) => return Err(format!("missing_server at {path}/server")),
        (_, true) => {}
    }
    Ok(())
}

fn lower_outbound(name: String, value: Value, path: &str) -> Result<Config, String> {
    let mut fields = object(value, path)?;
    check_server(&fields, path)?;
    let options = take_fields(&mut fields, DIRECT_OPTIONS);
    rename_field(&mut fields, "server", "address", path)?;
    let value = Value::Object(fields);
    let outbound: crate::config::ClientConfig = decode(value.clone(), path)?;
    if options.is_empty() {
        // The group owns the public name. The catalog allocates its leaf separately.
        let client = crate::config::ConfigSelection::Config(outbound);
        return Ok(single_chain(
            name,
            crate::config::ClientGroupMember::Client(client),
        ));
    }
    let mut options = options;
    options.insert("client_chain".into(), value);
    options.insert("client_group".into(), name.into());
    decode(Value::Object(options), path).map(Config::DirectOutbound)
}

fn single_chain(name: String, member: crate::config::ClientGroupMember) -> Config {
    Config::ClientConfigGroup(crate::config::ClientConfigGroup {
        client_group: name,
        group_type: crate::config::GroupType::RoundRobin,
        default: None,
        client_chains: crate::option_util::OneOrSome::One(member),
    })
}
