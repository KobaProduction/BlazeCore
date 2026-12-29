use super::{
    BTreeMap, Config, Lowerer, Map, Value, child, decode, insert_field, object, rename_field,
    take_fields,
};
use crate::config::types::groups::deserialize_present as present;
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
    #[serde(default, deserialize_with = "present")]
    tolerance: Option<u16>,
    #[serde(default, deserialize_with = "present")]
    expected_status: Option<String>,
    #[serde(default = "probe_lazy")]
    lazy: bool,
}

fn probe_interval() -> u64 {
    300
}
fn probe_timeout() -> u64 {
    5000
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

impl Probe {
    fn validate(&self) -> std::io::Result<()> {
        crate::config::UrlTestConfig {
            url: self.url.clone(),
            interval: self.interval,
            timeout: self.timeout,
            tolerance: self.tolerance.unwrap_or(50),
            lazy: self.lazy,
            strategy: Default::default(),
            expected_status: self.expected_status.clone(),
            fallback: None,
        }
        .validate()
    }
}

fn parse_probes(entries: BTreeMap<String, Value>) -> Result<BTreeMap<String, Probe>, String> {
    entries
        .into_iter()
        .map(|(name, value)| {
            let path = child("/probes", &name);
            let probe: Probe = decode(value, &path)?;
            probe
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
    if let Some(kind) = fields.get("type")
        && !matches!(
            kind.as_str(),
            Some("url-test" | "round-robin" | "least-load" | "fallback")
        )
    {
        return Err(format!("unexpected_probe at {probe_path}"));
    }
    insert_probe(fields, probe, path)
}

fn insert_probe(fields: &mut Map<String, Value>, probe: &Probe, path: &str) -> Result<(), String> {
    for (key, value) in [
        ("url", json!(probe.url)),
        ("interval", json!(probe.interval)),
        ("timeout", json!(probe.timeout)),
        ("lazy", json!(probe.lazy)),
    ] {
        insert_field(fields, key, value, path)?;
    }
    if let Some(tolerance) = probe.tolerance {
        insert_field(fields, "tolerance", json!(tolerance), path)?;
    }
    if let Some(expected) = &probe.expected_status {
        insert_field(fields, "expected_status", json!(expected), path)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GroupType;

    fn group_with_probe(kind: &str, probe: Value) -> Result<Value, String> {
        let group = json!({"type":kind, "probe":"main", "client_chains":["direct"]});
        compile_group(group, probe)
    }

    fn compile_group(group: Value, probe: Value) -> Result<Value, String> {
        let doc = json!({"version":1,"probes":{"main":probe},"groups":{"g":group}});
        let mut batch = super::super::Batch::default();
        batch.add(&doc.to_string(), None)?;
        let configs = batch.compile()?;
        let Config::ClientConfigGroup(group) = &configs[0] else {
            panic!()
        };
        let GroupType::UrlTest(config) = &group.group_type else {
            panic!()
        };
        assert_eq!(
            config.status_ranges().unwrap(),
            vec![(200, 204), (301, 301)]
        );
        Ok(serde_json::to_value(group).unwrap())
    }

    #[test]
    fn omitted_type_uses_round_robin_and_named_status_is_bounded_before_expansion() {
        let group = json!({"probe":"main","client_chains":["direct"]});
        let status = format!("{:<512}", "200-204,301");
        let mut probe = json!({"url":"https://probe.invalid/", "expected_status":status});
        let encoded = compile_group(group.clone(), probe.clone()).unwrap();
        assert_eq!(encoded["type"], "round-robin");
        assert_eq!(encoded["expected_status"], status);
        probe["expected_status"] = json!(format!("{status} "));
        let error = compile_group(group, probe).unwrap_err();
        assert!(
            error.contains("invalid_probe at") && error.contains("/probes/main"),
            "{error}"
        );
    }

    #[test]
    fn named_probes_keep_strategy_and_explicit_tolerance() {
        let mut probe = json!({"url":"https://probe.invalid/", "expected_status":"200-204,301"});
        for kind in ["url-test", "fallback", "round-robin", "least-load"] {
            let group = group_with_probe(kind, probe.clone()).unwrap();
            assert_eq!(group["type"], kind);
            assert_eq!(group["expected_status"], "200-204,301");
        }
        assert!(group_with_probe("selector", probe.clone()).is_err());
        probe["tolerance"] = json!(12);
        assert!(group_with_probe("least-load", probe.clone()).is_err());
        assert_eq!(
            group_with_probe("url-test", probe).unwrap()["tolerance"],
            12
        );
    }
}
