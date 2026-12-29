//! Builders for native JSON documents assembled from reusable protocol fixtures.

use serde_json::{Map, Value, json};
use std::io;

type Fields = Map<String, Value>;

/// Assemble a complete document from the reusable endpoint, rule, and setting records in tests.
pub fn document(records: &Value) -> Value {
    if records.get("version").is_some() {
        return records.clone();
    }
    let entries = records
        .as_array()
        .map_or_else(|| std::slice::from_ref(records), Vec::as_slice);
    let mut document = Document::new();
    for (index, record) in entries.iter().enumerate() {
        let fields = record
            .as_object()
            .expect("configuration fixture record must be an object")
            .clone();
        document.add(index, fields);
    }
    document.value
}

/// Serialize a fixture document at a file or FFI boundary.
pub fn to_string(records: &(impl serde::Serialize + ?Sized)) -> serde_json::Result<String> {
    let records = serde_json::to_value(records)?;
    serde_json::to_string_pretty(&document(&records))
}

/// Read JSON fixture text and assemble its named sections before launching the CLI.
pub fn prepare(text: &str) -> io::Result<String> {
    let source: Value = serde_json::from_str(text).map_err(io::Error::other)?;
    to_string(&source).map_err(io::Error::other)
}

struct Document {
    value: Value,
    sequence: usize,
}

impl Document {
    fn new() -> Self {
        Self {
            value: json!({
                "version": 1,
                "outbounds": {"direct": {"protocol": {"type": "direct"}}}
            }),
            sequence: 0,
        }
    }

    fn generated(&mut self, kind: &str) -> String {
        self.sequence += 1;
        format!("fixture-{kind}-{}", self.sequence)
    }

    fn set(&mut self, section: &str, name: String, value: Value) {
        set(&mut self.value[section], name, value);
    }

    fn add(&mut self, index: usize, mut record: Fields) {
        if let Some(name) = take_name(&mut record, "client_group") {
            self.add_client(name, record);
        } else if let Some(name) = take_name(&mut record, "rule_group") {
            let rules = take(&mut record, &["rules", "rule"]);
            let rules = self.rules(rules);
            self.set("rule_sets", name, json!({"type": "rules", "rules": rules}));
        } else if let Some(name) = take_name(&mut record, "rule_source_group") {
            let rules = take(&mut record, &["rules", "rule"]);
            self.set(
                "rule_sets",
                name,
                json!({"type": "sources", "rules": list(rules)}),
            );
        } else {
            self.add_credentials(index, record);
        }
    }
    fn add_credentials(&mut self, index: usize, mut record: Fields) {
        if let Some(name) = take_name(&mut record, "dns_group") {
            rename(&mut record, &["dns_servers", "dns_server"], "servers");
            set(
                &mut self.value["dns"]["groups"],
                name,
                Value::Object(record),
            );
        } else if let Some(name) = take_name(&mut record, "certificate_source") {
            self.set("certificates", name, Value::Object(record));
        } else if let Some(name) = take_name(&mut record, "pem") {
            record.insert("type".to_owned(), json!("pem"));
            self.set("certificates", name, Value::Object(record));
        } else {
            self.add_management(index, record);
        }
    }
    fn add_management(&mut self, index: usize, mut record: Fields) {
        if let Some(settings) = take(&mut record, &["global_settings", "global_limits"]) {
            self.add_settings(settings);
        } else if let Some(path) = record.remove("cache_file_path") {
            self.value["management"]["cache_file_path"] = path;
        } else if record.contains_key("clash_api_address") || record.contains_key("clash_api_path")
        {
            rename(&mut record, &["clash_api_address"], "listen");
            rename(&mut record, &["clash_api_path"], "path");
            set(
                &mut self.value["management"]["listeners"],
                format!("management-{index}"),
                Value::Object(record),
            );
        } else {
            self.add_inbound(index, record);
        }
    }

    fn add_settings(&mut self, settings: Value) {
        if let Value::Object(mut settings) = settings {
            if let Some(default) = settings.remove("default_dns") {
                self.value["dns"]["default"] = default;
            }
            if let Some(bootstrap) = settings.remove("wireguard_bootstrap_dns") {
                self.value["dns"]["bootstrap"] = bootstrap;
            }
            self.value["settings"] = Value::Object(settings);
        }
    }

    fn add_client(&mut self, name: String, mut record: Fields) {
        if ["type", "default", "url", "probe"]
            .iter()
            .any(|key| record.contains_key(*key))
        {
            self.set("groups", name, Value::Object(record));
            return;
        }
        let members = Self::take_members(&mut record);
        if !record.is_empty() {
            record.insert("protocol".to_owned(), json!({"type": "direct"}));
            self.set("outbounds", name, Value::Object(record));
        } else if let [member] = members.as_slice() {
            self.add_chain(name, member.clone());
        } else {
            self.set("groups", name, json!({"client_chains": members}));
        }
    }

    fn take_members(record: &mut Fields) -> Vec<Value> {
        let entry = take(
            record,
            &[
                "client_chain",
                "client_chains",
                "client_proxy",
                "client_proxies",
            ],
        );
        list(entry)
    }

    fn add_tun(
        &mut self,
        name: String,
        mut record: Fields,
        rules: Option<Value>,
        packet_rules: Option<Value>,
    ) {
        let mut inbound = Fields::new();
        if let Some(dns) = record.remove("dns") {
            inbound.insert("dns".to_owned(), dns);
        }
        if packet_rules.is_some() {
            record.insert(
                "packet_routing".to_owned(),
                json!(self.add_policy(packet_rules)),
            );
        }
        inbound.insert("tun".to_owned(), Value::Object(record));
        inbound.insert("routing".to_owned(), json!(self.add_policy(rules)));
        self.set("inbounds", name, Value::Object(inbound));
    }
    fn add_inbound(&mut self, index: usize, mut record: Fields) {
        let name = take_name(&mut record, "name").unwrap_or_else(|| format!("inbound-{index:04}"));
        let rules = take(&mut record, &["rules", "rule"]);
        let packet_rules = take(&mut record, &["packet_rules"]);
        if ["device_name", "device_fd", "auto_route"]
            .iter()
            .any(|key| record.contains_key(*key))
        {
            self.add_tun(name, record, rules, packet_rules);
            return;
        }
        rename(&mut record, &["address", "addresses"], "listen");
        if rules.is_some() || record.contains_key("listen") || record.contains_key("path") {
            record.insert("routing".to_owned(), json!(self.add_policy(rules)));
        }
        self.set("inbounds", name, Value::Object(record));
    }

    fn add_policy(&mut self, rules: Option<Value>) -> String {
        let name = self.generated("policy");
        let use_direct =
            rules.is_none() || rules.as_ref().and_then(Value::as_str) == Some("allow-all-direct");
        let mut rules = self.rules(rules);
        let default = if rules.last().is_some_and(is_unconditional) {
            rules.pop().unwrap()["action"].clone()
        } else if use_direct {
            json!({"type": "route", "target": "direct"})
        } else {
            json!({"type": "reject"})
        };
        self.set(
            "routing",
            name.clone(),
            json!({"rules": rules, "default": default}),
        );
        name
    }

    fn rules(&mut self, rules: Option<Value>) -> Vec<Value> {
        list(rules)
            .into_iter()
            .map(|rule| self.rule(rule))
            .collect()
    }

    fn rule(&mut self, rule: Value) -> Value {
        let Value::Object(mut rule) = rule else {
            return rule;
        };
        let action = rule.remove("action");
        let predicate = take(&mut rule, &["conditions", "match", "masks", "mask"])
            .or_else(|| source_predicate(&mut rule))
            .unwrap_or_else(|| json!({"any_destination": true}));
        rule.insert("match".to_owned(), predicate);
        let route = if action.as_ref().and_then(Value::as_str) == Some("block") {
            json!({"type": "reject"})
        } else {
            self.route(&mut rule)
        };
        rule.insert("action".to_owned(), route);
        Value::Object(rule)
    }

    fn route(&mut self, rule: &mut Fields) -> Value {
        let selection = take(rule, &["client_chain", "client_chains"]);
        let selection =
            selection.or_else(|| match take(rule, &["client_proxy", "client_proxies"])? {
                Value::Array(values) => Some(json!({"pool": values})),
                value => Some(value),
            });
        let target = self.route_target(selection);
        let mut action = json!({"type": "route", "target": target});
        rename_into(rule, &mut action, "override_address");
        action
    }

    fn route_target(&mut self, selection: Option<Value>) -> String {
        match selection {
            None => "direct".to_owned(),
            Some(Value::String(name)) => name,
            Some(selection) => {
                let name = self.generated("route");
                if let Value::Array(chains) = &selection
                    && chains
                        .iter()
                        .any(|chain| chain.is_array() || chain.get("chain").is_some())
                {
                    self.set("groups", name.clone(), json!({"client_chains": chains}));
                } else {
                    self.add_chain(name.clone(), selection);
                }
                name
            }
        }
    }

    fn add_chain(&mut self, name: String, chain: Value) {
        match chain {
            Value::Object(mut client)
                if client.contains_key("protocol") && !client.contains_key("name") =>
            {
                rename(&mut client, &["address"], "server");
                self.set("outbounds", name, Value::Object(client));
            }
            Value::Object(mut chain) if chain.contains_key("chain") => {
                self.set(
                    "chains",
                    name,
                    json!({"chain": list(chain.remove("chain"))}),
                );
            }
            chain => self.set("chains", name, json!({"chain": list(Some(chain))})),
        }
    }
}

fn set(section: &mut Value, name: String, value: Value) {
    if section.is_null() {
        *section = json!({});
    }
    section[name] = value;
}

fn take(record: &mut Fields, names: &[&str]) -> Option<Value> {
    names.iter().find_map(|name| record.remove(*name))
}

fn take_name(record: &mut Fields, key: &str) -> Option<String> {
    record.remove(key).map(|name| {
        name.as_str()
            .expect("named configuration fixture needs a name")
            .to_owned()
    })
}

fn rename(record: &mut Fields, names: &[&str], key: &str) {
    if let Some(value) = take(record, names) {
        record.insert(key.to_owned(), value);
    }
}

fn rename_into(record: &mut Fields, target: &mut Value, key: &str) {
    if let Some(value) = record.remove(key) {
        target[key] = value;
    }
}

fn is_unconditional(rule: &Value) -> bool {
    rule.as_object().is_some_and(|fields| fields.len() == 2)
        && (rule["match"] == "0.0.0.0/0" || rule["match"] == json!({"any_destination": true}))
}

fn source_predicate(rule: &mut Fields) -> Option<Value> {
    if !rule.contains_key("path") && !rule.contains_key("url") {
        return None;
    }
    let source = [
        "path",
        "url",
        "format",
        "behavior",
        "code",
        "attributes",
        "download",
        "update_interval",
    ]
    .into_iter()
    .filter_map(|field| rule.remove(field).map(|value| (field.to_owned(), value)))
    .collect();
    Some(Value::Object(source))
}

fn list(value: Option<Value>) -> Vec<Value> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => entries,
        Some(entry) => vec![entry],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_fixtures_without_type_stay_in_groups() {
        for (key, value) in [("url", "https://probe.invalid/"), ("probe", "main")] {
            let fixture = json!({"client_group":"out", key:value, "client_chains":["direct"]});
            let doc = document(&fixture);
            assert_eq!(doc["groups"]["out"][key], value);
            assert_eq!(doc["groups"]["out"]["client_chains"], json!(["direct"]));
            assert!(doc["outbounds"].get("out").is_none());
        }
    }
}
