use super::{BTreeMap, BTreeSet, Config, Lowerer, Map, Value, child, decode, optional_field};
use blazecore_domain::routing::DomainStrategy;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    rules: Vec<Value>,
    default: Action,
    domain_strategy: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RuleSet {
    Rules { rules: Vec<Value> },
    Sources { rules: Value },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "match")]
    predicate: Value,
    action: Action,
    no_resolve: Option<bool>,
    anti_dpi: Option<Value>,
    require_anti_dpi: Option<bool>,
    anti_dpi_auto: Option<Value>,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Route {
        target: String,
        override_address: Option<String>,
    },
    Reject,
}

type Policies = BTreeMap<String, PolicyEntry>;

#[cfg(test)]
mod tests;

impl Lowerer<'_> {
    pub(super) fn lower_routing(
        &mut self,
        routing: BTreeMap<String, Value>,
        sets: BTreeMap<String, Value>,
        targets: &BTreeSet<String>,
    ) -> Result<(), String> {
        let mut definitions = read_policies(routing)?;
        for (name, value) in sets {
            self.add_rule_set(&mut definitions, name, value)?;
        }
        let configs = self.compile_policies(&definitions, targets)?;
        for config in configs {
            self.emit(config, "");
        }
        Ok(())
    }

    fn add_rule_set(
        &mut self,
        definitions: &mut Policies,
        name: String,
        value: Value,
    ) -> Result<(), String> {
        let path = child("/rule_sets", &name);
        reject_builtin_policy(&name, &path)?;
        match decode(value, &path)? {
            RuleSet::Rules { rules } => {
                let entry = PolicyEntry {
                    path,
                    rules,
                    default: None,
                    strategy: DomainStrategy::AsIs,
                };
                definitions.insert(name, entry);
            }
            RuleSet::Sources { rules } => {
                let group = json!({"rule_source_group": name, "rules": rules});
                self.emit(Config::RuleSourceGroup(decode(group, &path)?), &path);
            }
        }
        Ok(())
    }

    fn compile_policies(
        &self,
        definitions: &Policies,
        targets: &BTreeSet<String>,
    ) -> Result<Vec<Config>, String> {
        let mut compiler = PolicyCompiler {
            definitions,
            targets,
            origins: self,
            active: BTreeSet::new(),
            remaining_nodes: 200_000,
            remaining_bytes: 32 * 1024 * 1024,
        };
        definitions
            .iter()
            .map(|(name, entry)| compiler.compile_group(name, entry))
            .collect()
    }
}

fn read_policies(routing: BTreeMap<String, Value>) -> Result<Policies, String> {
    let mut definitions = BTreeMap::new();
    for (name, value) in routing {
        let path = child("/routing", &name);
        reject_builtin_policy(&name, &path)?;
        let policy: Policy = decode(value, &path)?;
        definitions.insert(
            name,
            PolicyEntry {
                path,
                rules: policy.rules,
                default: Some(policy.default),
                strategy: domain_strategy(policy.domain_strategy.as_deref()),
            },
        );
    }
    Ok(definitions)
}

fn domain_strategy(value: Option<&str>) -> DomainStrategy {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "ipifnonmatch" => DomainStrategy::IpIfNonMatch,
        "ipondemand" => DomainStrategy::IpOnDemand,
        _ => DomainStrategy::AsIs,
    }
}

struct PolicyEntry {
    strategy: DomainStrategy,
    path: String,
    rules: Vec<Value>,
    default: Option<Action>,
}

struct PolicyCompiler<'a> {
    definitions: &'a BTreeMap<String, PolicyEntry>,
    targets: &'a BTreeSet<String>,
    origins: &'a Lowerer<'a>,
    active: BTreeSet<String>,
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl PolicyCompiler<'_> {
    fn compile_group(&mut self, name: &str, entry: &PolicyEntry) -> Result<Config, String> {
        let mut rules = Vec::new();
        self.expand(name, &entry.path, &mut rules)?;
        let last = rules
            .last_mut()
            .ok_or_else(|| format!("invalid_routing_policy at {}", entry.path))?;
        last.criteria.policy_default = entry.default.as_ref().map(|_| entry.strategy);
        Ok(Config::RuleConfigGroup(
            crate::config::types::groups::RuleConfigGroup {
                rule_group: name.to_owned(),
                rules: crate::option_util::OneOrSome::Some(rules),
            },
        ))
    }

    fn expand(
        &mut self,
        name: &str,
        path: &str,
        output: &mut Vec<crate::config::RuleConfig>,
    ) -> Result<(), String> {
        self.charge(0, path)?;
        if let Some(rule) = builtin_rule(name) {
            output.push(rule);
            return Ok(());
        }
        if self.active.len() == 64 || !self.active.insert(name.to_owned()) {
            return Err(format!("routing_cycle_or_depth_limit at {path}"));
        }
        let definitions = self.definitions;
        let entry = definitions
            .get(name)
            .ok_or_else(|| format!("unknown_routing_policy at {path}"))?;
        self.expand_entry(entry, output)?;
        self.active.remove(name);
        Ok(())
    }

    fn expand_entry(
        &mut self,
        entry: &PolicyEntry,
        output: &mut Vec<crate::config::RuleConfig>,
    ) -> Result<(), String> {
        for (index, rule) in entry.rules.iter().enumerate() {
            let path = format!("{}/rules/{index}", entry.path);
            if let Some(name) = rule.as_str() {
                self.expand(name, &path, output)?;
                continue;
            }
            self.charge(rule.to_string().len(), &path)?;
            let rule: Rule = decode(rule.clone(), &path)?;
            let record = rule.lower(self.targets, &path)?;
            output.push(self.decode_rule(record, &path)?);
        }
        if let Some(default) = &entry.default {
            output.push(self.default_rule(default, &entry.path)?);
        }
        Ok(())
    }

    fn default_rule(
        &mut self,
        default: &Action,
        parent: &str,
    ) -> Result<crate::config::RuleConfig, String> {
        let path = child(parent, "default");
        let rule = default
            .clone()
            .lower(json!({"any_destination": true}), self.targets, &path)?;
        self.charge(Value::Object(rule.clone()).to_string().len(), &path)?;
        self.decode_rule(Value::Object(rule), &path)
    }

    fn charge(&mut self, bytes: usize, path: &str) -> Result<(), String> {
        self.remaining_nodes = self
            .remaining_nodes
            .checked_sub(1)
            .ok_or_else(|| format!("routing_expansion_limit at {path}"))?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes)
            .ok_or_else(|| format!("routing_expansion_limit at {path}"))?;
        Ok(())
    }

    fn decode_rule(&self, record: Value, path: &str) -> Result<crate::config::RuleConfig, String> {
        let mut rule: crate::config::RuleConfig = decode(record, path)?;
        if let Some(file) = self.origins.origin(path) {
            let absolute = std::path::absolute(file)
                .map_err(|_| format!("invalid_rule_source_path at {path}"))?;
            let base = absolute
                .parent()
                .ok_or_else(|| format!("invalid_rule_source_path at {path}"))?;
            crate::rule_set::anchor_expression(&mut rule.criteria.expression, base)
                .map_err(|_| format!("invalid_rule_source_path at {path}"))?;
        }
        Ok(rule)
    }
}

fn reject_builtin_policy(name: &str, path: &str) -> Result<(), String> {
    if matches!(name, "allow-all-direct" | "block-all") {
        return Err(format!("reserved_routing_policy at {path}"));
    }
    Ok(())
}

fn builtin_rule(name: &str) -> Option<crate::config::RuleConfig> {
    match name {
        "allow-all-direct" => Some(crate::config::RuleConfig::default()),
        "block-all" => Some(crate::config::RuleConfig {
            action: crate::config::RuleActionConfig::Block,
            ..Default::default()
        }),
        _ => None,
    }
}

impl Rule {
    fn lower(self, targets: &BTreeSet<String>, path: &str) -> Result<Value, String> {
        let mut result = self
            .action
            .lower(self.predicate, targets, &child(path, "action"))?;
        optional_field(&mut result, "no_resolve", self.no_resolve.map(Value::Bool));
        optional_field(
            &mut result,
            "require_anti_dpi",
            self.require_anti_dpi.map(Value::Bool),
        );
        optional_field(&mut result, "anti_dpi", self.anti_dpi);
        optional_field(&mut result, "anti_dpi_auto", self.anti_dpi_auto);
        Ok(Value::Object(result))
    }
}

impl Action {
    fn lower(
        self,
        predicate: Value,
        targets: &BTreeSet<String>,
        path: &str,
    ) -> Result<Map<String, Value>, String> {
        let mut fields = Map::from_iter([("conditions".into(), predicate)]);
        match self {
            Self::Route {
                target,
                override_address,
            } => {
                set_route(&mut fields, target, override_address, targets, path)?;
            }
            Self::Reject => {
                fields.insert("action".into(), "block".into());
            }
        }
        Ok(fields)
    }
}

fn set_route(
    fields: &mut Map<String, Value>,
    target: String,
    override_address: Option<String>,
    targets: &BTreeSet<String>,
    path: &str,
) -> Result<(), String> {
    if !targets.contains(&target) {
        return Err(format!("unknown_outbound at {path}/target"));
    }
    fields.insert("action".into(), "allow".into());
    fields.insert("client_chain".into(), target.into());
    optional_field(
        fields,
        "override_address",
        override_address.map(Value::String),
    );
    Ok(())
}
