use super::{
    BTreeMap, Expression, Invocation, MAX_DEPTH, Parameter, Presets, Result, Selection, Value,
    child, error, expression,
};
use std::collections::BTreeSet;

pub(super) fn document(value: &Value, presets: &Presets) -> Result<()> {
    validate_definitions(presets)?;
    let mut validator = Validator {
        presets,
        calls: BTreeSet::new(),
    };
    validator.visit(value, "", &BTreeMap::new(), 0)
}

fn validate_definitions(presets: &Presets) -> Result<()> {
    let mut graph = BTreeMap::new();
    for (name, preset) in presets {
        let path = child(&child("/presets", name), "body");
        let mut validator = Validator {
            presets,
            calls: BTreeSet::new(),
        };
        validator.visit(&preset.body, &path, &preset.params, 0)?;
        graph.insert(name.clone(), validator.calls);
    }
    let mut complete = BTreeSet::new();
    for name in graph.keys() {
        check_cycle(name, &graph, &mut BTreeSet::new(), &mut complete)?;
    }
    Ok(())
}

fn check_cycle<'a>(
    name: &'a str,
    graph: &'a BTreeMap<String, BTreeSet<String>>,
    active: &mut BTreeSet<&'a str>,
    complete: &mut BTreeSet<&'a str>,
) -> Result<()> {
    if complete.contains(name) {
        return Ok(());
    }
    if active.len() >= MAX_DEPTH || !active.insert(name) {
        return Err(error(
            "preset_cycle_or_call_depth",
            &child("/presets", name),
        ));
    }
    for next in &graph[name] {
        check_cycle(next, graph, active, complete)?;
    }
    active.remove(name);
    complete.insert(name);
    Ok(())
}

struct Validator<'a> {
    presets: &'a Presets,
    calls: BTreeSet<String>,
}

impl Invocation<'_> {
    fn check_required(&self, params: &BTreeMap<String, Parameter>, args_path: &str) -> Result<()> {
        for (name, parameter) in params {
            if parameter.default.is_none()
                && self.arguments.is_none_or(|args| !args.contains_key(name))
            {
                return Err(error("missing_preset_argument", &child(args_path, name)));
            }
        }
        Ok(())
    }
}

impl Validator<'_> {
    fn visit(
        &mut self,
        value: &Value,
        path: &str,
        params: &BTreeMap<String, Parameter>,
        depth: usize,
    ) -> Result<()> {
        if depth >= MAX_DEPTH {
            return Err(error("preset_depth_limit", path));
        }
        match expression(value, path)? {
            Some(Expression::Parameter(name)) if !params.contains_key(name) => {
                Err(error("unknown_parameter", path))
            }
            Some(Expression::Parameter(_)) => Ok(()),
            Some(Expression::Use(call)) => self.call(call, path, params, depth),
            Some(Expression::Select(select)) => self.select(select, path, params, depth),
            None => self.children(value, path, params, depth),
        }
    }

    fn select(
        &mut self,
        select: Selection<'_>,
        path: &str,
        params: &BTreeMap<String, Parameter>,
        depth: usize,
    ) -> Result<()> {
        let path = child(path, "$select");
        self.visit(select.selector, &child(&path, "on"), params, depth + 1)?;
        let cases = child(&path, "cases");
        for (key, branch) in select.cases {
            self.visit(branch, &child(&cases, key), params, depth + 1)?;
        }
        if let Some(branch) = select.default {
            self.visit(branch, &child(&path, "default"), params, depth + 1)?;
        }
        Ok(())
    }

    fn call(
        &mut self,
        call: Invocation<'_>,
        path: &str,
        params: &BTreeMap<String, Parameter>,
        depth: usize,
    ) -> Result<()> {
        let preset = self
            .presets
            .get(call.name)
            .ok_or_else(|| error("unknown_preset", path))?;
        self.calls.insert(call.name.into());
        let args_path = child(path, "args");
        call.check_required(&preset.params, &args_path)?;
        for (name, value) in call.arguments.into_iter().flatten() {
            let path = child(&args_path, name);
            if !preset.params.contains_key(name) {
                return Err(error("unknown_preset_argument", &path));
            }
            self.visit(value, &path, params, depth + 1)?;
        }
        Ok(())
    }

    fn children(
        &mut self,
        value: &Value,
        path: &str,
        params: &BTreeMap<String, Parameter>,
        depth: usize,
    ) -> Result<()> {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    self.visit(value, &child(path, key), params, depth + 1)?;
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    self.visit(value, &child(path, &index.to_string()), params, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
