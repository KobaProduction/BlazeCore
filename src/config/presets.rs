use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::{Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

mod evaluate;
mod validate;

const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 200_000;
const MAX_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Diagnostic {
    code: &'static str,
    path: String,
    calls: Vec<String>,
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = if self.path.is_empty() {
            "#"
        } else {
            &self.path
        };
        write!(out, "{} at {}", self.code, path)?;
        if !self.calls.is_empty() {
            write!(
                out,
                " through {}",
                self.calls
                    .iter()
                    .rev()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" -> ")
            )?;
        }
        Ok(())
    }
}

type Result<T> = std::result::Result<T, Diagnostic>;

fn error(code: &'static str, path: &str) -> Diagnostic {
    Diagnostic {
        code,
        path: path.into(),
        calls: Vec::new(),
    }
}

pub(super) fn child(parent: &str, key: &str) -> String {
    format!("{parent}/{}", key.replace('~', "~0").replace('/', "~1"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preset {
    #[serde(default)]
    params: BTreeMap<String, Parameter>,
    body: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameter {
    #[serde(rename = "type")]
    kind: ParameterType,
    #[serde(rename = "enum", default, deserialize_with = "present")]
    choices: Option<BTreeSet<String>>,
    #[serde(default, deserialize_with = "present")]
    default: Option<Value>,
}

fn present<'de, D, T>(input: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ParameterType {
    String,
    Boolean,
    Integer,
    Number,
    Object,
    Array,
}

impl Parameter {
    fn accepts(&self, value: &Value) -> bool {
        let type_matches = match self.kind {
            ParameterType::String => value.is_string(),
            ParameterType::Boolean => value.is_boolean(),
            ParameterType::Integer => value.as_i64().is_some() || value.as_u64().is_some(),
            ParameterType::Number => value.is_number(),
            ParameterType::Object => value.is_object(),
            ParameterType::Array => value.is_array(),
        };
        type_matches
            && self
                .choices
                .as_ref()
                .is_none_or(|choices| value.as_str().is_some_and(|s| choices.contains(s)))
    }

    fn validate(&self, path: &str) -> Result<()> {
        if self.choices.as_ref().is_some_and(|choices| {
            choices.is_empty() || !matches!(self.kind, ParameterType::String)
        }) {
            return Err(error("invalid_parameter_enum", path));
        }
        if self
            .default
            .as_ref()
            .is_some_and(|value| !self.accepts(value))
        {
            return Err(error("invalid_parameter_default", path));
        }
        Ok(())
    }
}

enum Expression<'a> {
    Parameter(&'a str),
    Use(Invocation<'a>),
    Select(Selection<'a>),
}

struct Invocation<'a> {
    name: &'a str,
    arguments: Option<&'a Map<String, Value>>,
}

struct Selection<'a> {
    selector: &'a Value,
    cases: &'a Map<String, Value>,
    default: Option<&'a Value>,
}

fn expression<'a>(value: &'a Value, path: &str) -> Result<Option<Expression<'a>>> {
    let Some(map) = value.as_object() else {
        return Ok(None);
    };
    if map.contains_key("$param") {
        return parse_parameter(map, path).map(Some);
    }
    if map.contains_key("$use") {
        return parse_use(map, path).map(Some);
    }
    if map.contains_key("$select") {
        return parse_select(map, path).map(Some);
    }
    Ok(None)
}

fn parse_parameter<'a>(map: &'a Map<String, Value>, path: &str) -> Result<Expression<'a>> {
    match (map.len(), map["$param"].as_str()) {
        (1, Some(name)) => Ok(Expression::Parameter(name)),
        _ => Err(error("invalid_parameter_reference", path)),
    }
}

fn parse_use<'a>(map: &'a Map<String, Value>, path: &str) -> Result<Expression<'a>> {
    let name = map["$use"]
        .as_str()
        .ok_or_else(|| error("invalid_preset_call", path))?;
    let arguments = match map.get("args") {
        Some(Value::Object(args)) => Some(args),
        None => None,
        _ => return Err(error("invalid_preset_arguments", path)),
    };
    if map.len() != 1 + usize::from(arguments.is_some()) {
        return Err(error("invalid_preset_call", path));
    }
    Ok(Expression::Use(Invocation { name, arguments }))
}

fn parse_select<'a>(outer: &'a Map<String, Value>, path: &str) -> Result<Expression<'a>> {
    let select = outer["$select"]
        .as_object()
        .ok_or_else(|| error("invalid_select", path))?;
    let selector = select
        .get("on")
        .ok_or_else(|| error("invalid_select", path))?;
    let cases = select
        .get("cases")
        .and_then(Value::as_object)
        .ok_or_else(|| error("invalid_select", path))?;
    let default = select.get("default");
    if outer.len() != 1 || select.len() != 2 + usize::from(default.is_some()) {
        return Err(error("invalid_select", path));
    }
    Ok(Expression::Select(Selection {
        selector,
        cases,
        default,
    }))
}

type Presets = BTreeMap<String, Preset>;
pub(super) type Origins = BTreeMap<String, PathBuf>;

pub(super) fn origin_at<'a>(origins: &'a Origins, mut path: &str) -> Option<&'a Path> {
    loop {
        if let Some(origin) = origins.get(path) {
            return Some(origin.as_path());
        }
        path = path.rsplit_once('/')?.0;
    }
}

#[cfg(test)]
pub(super) fn expand(input: &str) -> Result<Value> {
    expand_document(Value::Object(parse_document(input)?), &Origins::new()).map(|result| result.0)
}

pub(super) fn parse_document(input: &str) -> Result<Map<String, Value>> {
    if input.len() as u64 > super::input::MAX_CONFIG_FILE_BYTES {
        return Err(error("config_input_limit", ""));
    }
    let Value::Object(root) = parse_json(input)? else {
        return Err(error("expected_document", ""));
    };
    if root.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(error("unsupported_config_version", "/version"));
    }
    Ok(root)
}

pub(super) fn expand_document(mut document: Value, origins: &Origins) -> Result<(Value, Origins)> {
    let presets = definitions(
        document
            .as_object_mut()
            .and_then(|root| root.remove("presets")),
    )?;
    validate::document(&document, &presets)?;
    evaluate::expand(&document, &presets, origins)
}

fn definitions(value: Option<Value>) -> Result<Presets> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let Value::Object(entries) = value else {
        return Err(error("expected_presets_object", "/presets"));
    };
    entries
        .into_iter()
        .map(|(name, value)| {
            let path = child("/presets", &name);
            let preset: Preset = serde_json::from_value(value)
                .map_err(|_| error("invalid_preset_definition", &path))?;
            for (name, parameter) in &preset.params {
                parameter.validate(&child(&child(&path, "params"), name))?;
            }
            Ok((name, preset))
        })
        .collect()
}

#[derive(Default)]
struct Budget {
    nodes: usize,
    bytes: usize,
}

impl Budget {
    fn node(&mut self, value: &Value, path: &str, depth: usize) -> Result<()> {
        self.nodes += 1;
        if depth >= MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(error("preset_expansion_limit", path));
        }
        let bytes = match value {
            Value::String(value) => value.len().saturating_mul(6).saturating_add(2),
            Value::Number(_) => 32,
            _ => 5,
        };
        self.charge(bytes, path)
    }

    fn charge(&mut self, bytes: usize, path: &str) -> Result<()> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_EXPANDED_BYTES {
            return Err(error("preset_output_limit", path));
        }
        Ok(())
    }
}

pub(super) fn validate_expanded_document(value: &Value) -> Result<()> {
    measure_expanded(value, &mut Budget::default(), 0)
}

fn measure_expanded(value: &Value, budget: &mut Budget, depth: usize) -> Result<()> {
    budget.node(value, "", depth)?;
    match value {
        Value::Array(values) => {
            for value in values {
                measure_expanded(value, budget, depth + 1)?;
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                budget.charge(key.len().saturating_mul(6).saturating_add(4), "")?;
                measure_expanded(value, budget, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

struct JsonInput<'a> {
    nodes: &'a std::cell::Cell<usize>,
    path: String,
}

impl<'de> serde::de::DeserializeSeed<'de> for JsonInput<'_> {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Value, D::Error> {
        let nodes = self.nodes.get() + 1;
        if nodes > MAX_NODES {
            return Err(D::Error::custom("configuration JSON node limit"));
        }
        self.nodes.set(nodes);
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonInput<'_> {
    type Value = Value;

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("a JSON value")
    }

    fn visit_bool<E: Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: Error>(self, value: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_str<E: Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E: Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self.child(&values.len().to_string()))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let item = self.child(&key);
            if values.contains_key(&key) {
                return Err(A::Error::custom(format!(
                    "duplicate JSON key {}",
                    item.path
                )));
            }
            values.insert(key, map.next_value_seed(item)?);
        }
        Ok(Value::Object(values))
    }
}

impl<'a> JsonInput<'a> {
    fn child(&self, key: &str) -> Self {
        Self {
            nodes: self.nodes,
            path: child(&self.path, key),
        }
    }
}

pub(super) fn parse_json(input: &str) -> Result<Value> {
    use serde::de::DeserializeSeed;
    let mut decoder = serde_json::Deserializer::from_str(input);
    let nodes = std::cell::Cell::new(0);
    let value = JsonInput {
        nodes: &nodes,
        path: String::new(),
    }
    .deserialize(&mut decoder)
    .map_err(json_error)?;
    decoder.end().map_err(json_error)?;
    Ok(value)
}

fn json_error(error_detail: serde_json::Error) -> Diagnostic {
    let detail = error_detail.to_string();
    if let Some(path) = detail.strip_prefix("duplicate JSON key ") {
        let path = path.rsplit_once(" at line ").map_or(path, |(path, _)| path);
        return error("duplicate_json_key", path);
    }
    if detail.starts_with("configuration JSON node limit") {
        return error("config_input_limit", "");
    }
    error("invalid_json", "")
}

#[cfg(test)]
#[path = "presets/tests.rs"]
mod tests;
