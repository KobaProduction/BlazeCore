use super::*;
type Remotes = std::collections::BTreeMap<PathBuf, RuleSource>;
pub(crate) fn remote_sources(configs: &mut [Config]) -> io::Result<Vec<RuleSource>> {
    let directory = cache_directory(configs)?;
    let mut sources = std::collections::BTreeMap::<PathBuf, RuleSource>::new();
    visit_sources(configs, &mut |source| {
        if source.parsed_url()?.is_none() {
            return Ok(());
        }
        match directory.as_deref() {
            None => memory_path(source)?,
            Some(directory) => cache_path(source, directory)?,
        }
        insert_remote(&mut sources, source)
    })?;
    Ok(sources.into_values().collect())
}
fn memory_path(source: &mut RuleSource) -> io::Result<()> {
    let path = PathBuf::from(format!("remote:{}.rules", source.content_identity()?));
    if !source.path.as_os_str().is_empty() && source.path != path {
        return Err(invalid(
            "remote path requires rule_cache_dir; omit path for memory-only sources",
        ));
    }
    source.path = path;
    Ok(())
}
fn cache_path(source: &mut RuleSource, directory: &Path) -> io::Result<()> {
    if source.path.as_os_str().is_empty() {
        source.path = directory.join(format!("{}.rules", source.content_identity()?));
    }
    if !source.path.is_absolute() {
        return Err(invalid(
            "remote cache paths must be absolute for string configs",
        ));
    }
    source.path = std::path::absolute(&source.path)?;
    Ok(())
}
fn insert_remote(sources: &mut Remotes, source: &RuleSource) -> io::Result<()> {
    if let Some(previous) = sources.get(&source.path) {
        if serde_json::to_value(previous)? != serde_json::to_value(source)? {
            return Err(invalid("conflicting remote sources share a cache path"));
        }
        return Ok(());
    }
    if sources.len() >= 1024 {
        return Err(invalid("remote source limit exceeded (1024)"));
    }
    sources.insert(source.path.clone(), source.clone());
    Ok(())
}
pub(crate) fn normalize_sources(
    configs: &mut [Config],
    compiler: &mut Compiler,
) -> io::Result<Vec<RuleSource>> {
    let deliveries = remote_sources(configs)?;
    register_remote_files(&deliveries, compiler)?;
    visit_sources(configs, &mut |source| {
        source.url = None;
        source.download = None;
        source.update_interval = None;
        Ok(())
    })?;
    Ok(deliveries)
}
fn register_remote_files(deliveries: &[RuleSource], compiler: &mut Compiler) -> io::Result<()> {
    for source in deliveries {
        compiler
            .remote_files
            .insert(source.path.clone(), source.url_format()?);
        // Retained remote indexes are resident before any local source decodes.
        if compiler
            .memory
            .as_ref()
            .is_some_and(|memory| memory.contains_key(&source.path))
        {
            load_source(source, compiler)?;
        }
    }
    Ok(())
}
pub fn load(configs: &mut [Config], compiler: &mut Compiler) -> io::Result<()> {
    compiler.groups.register_policy("allow-all-direct".into());
    compiler.groups.register_policy("block-all".into());
    let mut names = compiler.groups.policy_names().clone();
    for config in configs.iter() {
        let Some(name) = register(config, compiler)? else {
            continue;
        };
        if name.is_empty() || !names.insert(name.clone()) {
            return Err(invalid(format!(
                "duplicate or empty rule group name: {name}"
            )));
        }
    }
    compiler.groups.validate_depths().map_err(invalid_error)?;
    validate_references(configs, compiler, &names)?;
    compile_groups(configs, compiler)
}
fn compile_groups(configs: &[Config], compiler: &mut Compiler) -> io::Result<()> {
    for config in configs.iter() {
        if let Config::RuleSourceGroup(group) = config {
            compiler.compile(crate::rules::Expression::RuleSourceGroup(
                group.rule_source_group.clone(),
            ))?;
        }
    }
    Ok(())
}
fn register<'a>(config: &'a Config, compiler: &mut Compiler) -> io::Result<Option<&'a String>> {
    match config {
        Config::RuleConfigGroup(group) => {
            if group.rules.iter().next().is_none() {
                return Err(invalid("rule group cannot be empty"));
            }
            compiler.groups.register_policy(group.rule_group.clone());
            Ok(Some(&group.rule_group))
        }
        Config::RuleSourceGroup(group) => {
            if group.rules.is_empty() {
                return Err(invalid("rule source group cannot be empty"));
            }
            compiler.groups.register(
                group.rule_source_group.clone(),
                crate::rules::Expression::or(group.rules.clone()),
            );
            Ok(Some(&group.rule_source_group))
        }
        _ => Ok(None),
    }
}
fn validate_references(
    configs: &mut [Config],
    compiler: &Compiler,
    names: &HashSet<String>,
) -> io::Result<()> {
    rule_visit::visit(configs, &mut |_| Ok(()), &mut |name| {
        if compiler.groups.policy_names().contains(name) {
            Ok(())
        } else if names.contains(name) {
            Err(invalid(format!(
                "'{name}' is a rule source group; reference it with masks: {{rule_source_group: {name}}} and an action"
            )))
        } else {
            Err(invalid(format!("unknown rule group: {name}")))
        }
    })
}
