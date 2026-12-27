use super::{BTreeMap, BTreeSet, Path, PathBuf, Value, child, presets};

pub(super) fn anchor_literal_paths(
    source: &mut Value,
    origins: &presets::Origins,
) -> Result<(), String> {
    let names = source
        .get("certificates")
        .and_then(Value::as_object)
        .map(|objects| objects.keys().cloned().collect())
        .unwrap_or_default();
    let mut anchors = LiteralAnchors {
        origins,
        keys: Vec::new(),
        names,
        prefixes: BTreeMap::new(),
    };
    anchors.visit(source, "", false)
}

struct LiteralAnchors<'a> {
    keys: Vec<String>,
    origins: &'a presets::Origins,
    names: BTreeSet<String>,
    prefixes: BTreeMap<PathBuf, PathBuf>,
}

impl LiteralAnchors<'_> {
    fn visit(&mut self, value: &mut Value, path: &str, source_group: bool) -> Result<(), String> {
        match value {
            Value::Object(fields) => {
                let source_group = source_group || self.is_source_group(fields);
                for (key, value) in fields {
                    self.child(key, value, path, source_group)?;
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter_mut().enumerate() {
                    self.child(&index.to_string(), value, path, source_group)?;
                }
            }
            Value::String(value) => self.anchor(value, path, source_group)?,
            _ => {}
        }
        Ok(())
    }

    fn child(
        &mut self,
        key: &str,
        value: &mut Value,
        parent: &str,
        source_group: bool,
    ) -> Result<(), String> {
        self.keys.push(key.to_owned());
        let result = self.visit(value, &child(parent, key), source_group);
        self.keys.pop();
        result
    }

    fn anchor(&mut self, value: &mut String, path: &str, source_group: bool) -> Result<(), String> {
        let Some(file) = self.origins.get(path) else {
            return Ok(());
        };
        if value.is_empty() || !Path::new(value.as_str()).is_relative() {
            return Ok(());
        }
        let pem = pem_field(&self.keys)
            && !self.names.contains(value.as_str())
            && crate::config::is_pem_file_path(value);
        if !pem && !explicit_path(&self.keys, source_group) {
            return Ok(());
        }
        let base = prefix(&mut self.prefixes, file, path)?;
        let anchored = base.join(value.as_str());
        *value = anchored
            .to_str()
            .ok_or_else(|| format!("invalid_config_path at {path}"))?
            .to_owned();
        Ok(())
    }

    fn is_source_group(&self, fields: &serde_json::Map<String, Value>) -> bool {
        self.keys.len() == 2
            && self.keys[0] == "rule_sets"
            && fields.get("type").and_then(Value::as_str) == Some("sources")
    }
}

fn prefix<'a>(
    prefixes: &'a mut BTreeMap<PathBuf, PathBuf>,
    file: &Path,
    path: &str,
) -> Result<&'a Path, String> {
    use std::collections::btree_map::Entry;
    match prefixes.entry(file.to_owned()) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let absolute =
                std::path::absolute(file).map_err(|_| format!("invalid_config_path at {path}"))?;
            let parent = absolute
                .parent()
                .ok_or_else(|| format!("invalid_config_path at {path}"))?;
            Ok(entry.insert(parent.to_owned()))
        }
    }
}

fn explicit_path(keys: &[String], source_group: bool) -> bool {
    keys == ["management", "cache_file_path"]
        || keys == ["settings", "rule_cache_dir"]
        || listener_path(keys)
        || resource_path(keys, source_group)
}

fn listener_path(keys: &[String]) -> bool {
    match keys {
        [scope, _, path] if scope == "inbounds" && path == "path" => true,
        [scope, section, _, path]
            if scope == "management" && section == "listeners" && path == "path" =>
        {
            true
        }
        _ => false,
    }
}

fn resource_path(keys: &[String], source_group: bool) -> bool {
    match keys {
        [scope, _, key] if scope == "certificates" => matches!(
            key.as_str(),
            "path" | "cert" | "key" | "state_dir" | "ca_cert"
        ),
        [scope, _, key] | [scope, _, key, _]
            if scope == "rule_sets" && source_group && key == "rules" =>
        {
            true
        }
        _ => rule_source_path(keys),
    }
}

fn rule_source_path(keys: &[String]) -> bool {
    let Some((field, parent)) = keys.split_last() else {
        return false;
    };
    if field != "path" {
        return false;
    }
    parent
        .iter()
        .rev()
        .find(|key| {
            !matches!(key.as_str(), "all" | "any" | "not")
                && !key.bytes().all(|byte| byte.is_ascii_digit())
        })
        .is_some_and(|key| is_rule_field(key))
}

fn is_rule_field(key: &str) -> bool {
    matches!(
        key,
        "match" | "conditions" | "masks" | "rule" | "rules" | "override_rules" | "packet_rules"
    )
}

fn pem_field(keys: &[String]) -> bool {
    let mut keys = keys.iter().rev();
    let Some(field) = keys.next() else {
        return false;
    };
    matches!(field.as_str(), "cert" | "key" | "client_ca_certs")
        || (field.bytes().all(|byte| byte.is_ascii_digit())
            && keys.next().is_some_and(|field| field == "client_ca_certs"))
}
