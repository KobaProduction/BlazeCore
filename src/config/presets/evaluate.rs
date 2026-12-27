use super::{
    BTreeMap, Budget, Expression, Invocation, Map, Origins, Parameter, Path, PathBuf, Presets,
    Result, Selection, Value, child, error, expression, origin_at,
};

type Bindings = BTreeMap<String, Argument>;

struct Argument {
    value: Value,
    origins: Origins,
}

struct CallSite<'a> {
    path: &'a str,
    params: &'a Bindings,
    depth: usize,
}

pub(super) fn expand(
    document: &Value,
    presets: &Presets,
    origins: &Origins,
) -> Result<(Value, Origins)> {
    let mut evaluator = Evaluator {
        presets,
        budget: Budget::default(),
        origins,
        expanded: Origins::new(),
        definition_file: None,
        provenance_bytes: 0,
    };
    let value = evaluator.value(document, "", &Bindings::new(), 0)?;
    Ok((value, evaluator.expanded))
}

struct Evaluator<'a> {
    presets: &'a Presets,
    budget: Budget,
    origins: &'a Origins,
    expanded: Origins,
    definition_file: Option<PathBuf>,
    provenance_bytes: usize,
}

impl Evaluator<'_> {
    fn value(
        &mut self,
        value: &Value,
        path: &str,
        params: &Bindings,
        depth: usize,
    ) -> Result<Value> {
        self.budget.node(value, path, depth)?;
        match expression(value, path)? {
            Some(Expression::Parameter(name)) => self.parameter(name, path, params, depth),
            Some(Expression::Use(call)) => self.call(
                call,
                CallSite {
                    path,
                    params,
                    depth,
                },
            ),
            Some(Expression::Select(select)) => self.select(select, path, params, depth),
            None => self.children(value, path, depth, Some(params)),
        }
    }

    fn parameter(
        &mut self,
        name: &str,
        path: &str,
        params: &Bindings,
        depth: usize,
    ) -> Result<Value> {
        let bound = params
            .get(name)
            .ok_or_else(|| error("unknown_parameter", path))?;
        let value = self.literal(&bound.value, path, depth + 1)?;
        for (relative, file) in &bound.origins {
            self.record_origin(format!("{path}{relative}"), file.clone())?;
        }
        Ok(value)
    }

    fn select(
        &mut self,
        select: Selection<'_>,
        path: &str,
        params: &Bindings,
        depth: usize,
    ) -> Result<Value> {
        let Selection {
            selector,
            cases,
            default,
        } = select;
        let (selector, _) =
            self.capture(|evaluator| evaluator.value(selector, path, params, depth + 1))?;
        let key = selector
            .as_str()
            .ok_or_else(|| error("expected_select_string", path))?;
        let branch = cases
            .get(key)
            .or(default)
            .ok_or_else(|| error("no_select_case", path))?;
        self.value(branch, path, params, depth + 1)
    }

    fn call(&mut self, call: Invocation<'_>, site: CallSite<'_>) -> Result<Value> {
        let Invocation { name, arguments } = call;
        let preset = self
            .presets
            .get(name)
            .ok_or_else(|| error("unknown_preset", site.path))?;
        let file = origin_at(self.origins, &child("/presets", name)).map(Path::to_owned);
        let bound = self.bind(&preset.params, arguments, &site, file.as_deref())?;
        self.in_file(file, |evaluator| {
            evaluator.value(&preset.body, site.path, &bound, site.depth + 1)
        })
        .map_err(|mut diagnostic| {
            diagnostic.calls.push(name.to_owned());
            diagnostic
        })
    }

    fn bind(
        &mut self,
        params: &BTreeMap<String, Parameter>,
        arguments: Option<&Map<String, Value>>,
        site: &CallSite<'_>,
        file: Option<&Path>,
    ) -> Result<Bindings> {
        let mut bound = Bindings::new();
        let args_path = child(site.path, "args");
        for (name, parameter) in params {
            let path = child(&args_path, name);
            let caller = CallSite {
                path: &path,
                params: site.params,
                depth: site.depth + 1,
            };
            let supplied = arguments.and_then(|args| args.get(name));
            let argument = self.argument(supplied, parameter, caller, file)?;
            bound.insert(name.clone(), argument);
        }
        Ok(bound)
    }

    fn argument(
        &mut self,
        supplied: Option<&Value>,
        parameter: &Parameter,
        site: CallSite<'_>,
        definition_file: Option<&Path>,
    ) -> Result<Argument> {
        let CallSite {
            path,
            params: caller,
            depth,
        } = site;
        let (value, origins) = self.capture(|evaluator| match supplied {
            Some(value) => evaluator.value(value, path, caller, depth),
            None => evaluator.default_value(parameter, path, depth, definition_file),
        })?;
        if !parameter.accepts(&value) {
            return Err(error("invalid_preset_argument_type", path));
        }
        Ok(Argument {
            value,
            origins: relative_origins(origins, path),
        })
    }

    fn default_value(
        &mut self,
        parameter: &Parameter,
        path: &str,
        depth: usize,
        file: Option<&Path>,
    ) -> Result<Value> {
        let value = parameter
            .default
            .as_ref()
            .ok_or_else(|| error("missing_preset_argument", path))?;
        self.in_file(file.map(Path::to_owned), |evaluator| {
            evaluator.literal(value, path, depth)
        })
    }

    fn capture(
        &mut self,
        evaluate: impl FnOnce(&mut Self) -> Result<Value>,
    ) -> Result<(Value, Origins)> {
        let parent = std::mem::take(&mut self.expanded);
        let value = evaluate(self);
        let origins = std::mem::replace(&mut self.expanded, parent);
        value.map(|value| (value, origins))
    }

    fn in_file(
        &mut self,
        file: Option<PathBuf>,
        evaluate: impl FnOnce(&mut Self) -> Result<Value>,
    ) -> Result<Value> {
        let parent = std::mem::replace(&mut self.definition_file, file);
        let value = evaluate(self);
        self.definition_file = parent;
        value
    }

    fn record_origin(&mut self, path: String, file: PathBuf) -> Result<()> {
        self.provenance_bytes = self
            .provenance_bytes
            .saturating_add(path.len() + file.as_os_str().len() + 64);
        if self.provenance_bytes > 64 * 1024 * 1024 {
            return Err(error("preset_provenance_limit", &path));
        }
        self.expanded.insert(path, file);
        Ok(())
    }

    fn literal(&mut self, value: &Value, path: &str, depth: usize) -> Result<Value> {
        self.budget.node(value, path, depth)?;
        self.children(value, path, depth, None)
    }

    fn children(
        &mut self,
        value: &Value,
        path: &str,
        depth: usize,
        params: Option<&Bindings>,
    ) -> Result<Value> {
        match value {
            Value::Object(values) => self.object(values, path, depth, params),
            Value::Array(values) => values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    self.child(value, &child(path, &index.to_string()), depth + 1, params)
                })
                .collect::<Result<Vec<_>>>()
                .map(Value::Array),
            Value::String(_) => self.string(value, path),
            _ => Ok(value.clone()),
        }
    }

    fn object(
        &mut self,
        values: &Map<String, Value>,
        path: &str,
        depth: usize,
        params: Option<&Bindings>,
    ) -> Result<Value> {
        values
            .iter()
            .map(|(key, value)| {
                let next_path = child(path, key);
                self.budget
                    .charge(key.len().saturating_mul(6).saturating_add(4), &next_path)?;
                self.child(value, &next_path, depth + 1, params)
                    .map(|value| (key.clone(), value))
            })
            .collect::<Result<Map<_, _>>>()
            .map(Value::Object)
    }

    fn string(&mut self, value: &Value, path: &str) -> Result<Value> {
        let file = self
            .definition_file
            .as_deref()
            .or_else(|| origin_at(self.origins, path));
        if let Some(file) = file {
            self.record_origin(path.to_owned(), file.to_owned())?;
        }
        Ok(value.clone())
    }

    fn child(
        &mut self,
        value: &Value,
        path: &str,
        depth: usize,
        params: Option<&Bindings>,
    ) -> Result<Value> {
        match params {
            Some(params) => self.value(value, path, params, depth),
            None => self.literal(value, path, depth),
        }
    }
}

fn relative_origins(origins: Origins, path: &str) -> Origins {
    origins
        .into_iter()
        .map(|(key, file)| (key[path.len()..].to_owned(), file))
        .collect()
}
