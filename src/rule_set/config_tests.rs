use super::*;
use crate::config::{ResolvedConfig, RuleConfig, create_server_configs};
use crate::rules::Outcome;
use serde_json::{Value, json};

fn server(rules: Value) -> Value {
    json!({"address": "127.0.0.1:1080", "protocol": {"type": "socks"}, "rules": rules})
}

fn write_domains(path: &Path, name: &str) {
    std::fs::write(
        path,
        json!({"version": 1, "rules": [{"domain": [name]}]}).to_string(),
    )
    .unwrap();
}

fn compile(value: Value, config_file: &Path) -> io::Result<crate::config::ValidatedConfigs> {
    let mut configs = serde_json::from_value::<Vec<Config>>(value).unwrap();
    anchor(&mut configs, config_file)?;
    create_server_configs(configs)
}

mod groups;
#[test]
fn source_unions_inline_references_and_policy_order() {
    groups::union();
}
#[test]
fn native_source_groups_compose_and_forward_reference_without_actions() {
    groups::forward();
}
#[test]
fn flat_sources_are_policy_shorthand_not_source_groups() {
    groups::flat();
}
#[test]
fn source_group_depth_is_order_independent_and_includes_callers() {
    groups::depth();
}
#[test]
fn source_group_work_budget_counts_repeated_references_and_caller_compositions() {
    groups::work();
}

#[cfg(unix)]
#[test]
fn managed_cache_namespace_rejects_dangling_local_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir(&cache_dir).unwrap();
    let path = cache_dir.join("cache.json");
    let alias = dir.path().join("alias.json");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    let mut configs: Vec<Config> = serde_json::from_value(json!([
        {"global_settings": {"rule_cache_dir": cache_dir}},
        {"rule_source_group": "local", "rules": [{"path": alias}]}
    ]))
    .unwrap();
    let error = validate_remote_paths(&mut configs, &[]).unwrap_err();
    assert!(error.to_string().contains("local aliases"), "{error}");
}

#[test]
fn inline_and_named_sources_share_the_same_predicate() {
    let dir = tempfile::tempdir().unwrap();
    write_domains(&dir.path().join("a.json"), "a.example");
    let mut configs: Vec<Config> = serde_json::from_value(json!([
        {"rule_source_group": "files", "rules": ["a.json"]},
        server(json!([
            {"masks": {"rule_source_group": "files"}},
            {"masks": {"path": "a.json", "format": "singbox_json"}},
        ])),
    ]))
    .unwrap();
    anchor(&mut configs, &dir.path().join("config.json")).unwrap();
    let mut compiler = Compiler::default();
    load(&mut configs, &mut compiler).unwrap();
    rule_visit::compile(&mut configs, &mut compiler).unwrap();
    check_cached(&configs, &compiler);
}
fn check_cached(configs: &[Config], compiler: &Compiler) {
    let Config::Server(server) = &configs[1] else {
        panic!("expected server")
    };
    for selection in server.rules.iter() {
        let crate::config::ConfigSelection::Config(rule) = selection else {
            panic!("expected inline rule")
        };
        assert!(Arc::ptr_eq(
            rule.criteria.compiled.as_ref().unwrap(),
            compiler.groups.compiled("files").unwrap()
        ));
    }
    assert_eq!(compiler.sources.len(), 1);
}

#[test]
fn group_names_are_unique_and_cross_kind_references_fail() {
    let dir = tempfile::tempdir().unwrap();
    write_domains(&dir.path().join("a.json"), "a.example");
    for (value, message) in invalid_groups()
        .into_iter()
        .chain(invalid_policy())
        .chain(duplicates())
    {
        let error = compile(value, &dir.path().join("config.json"))
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
    }
}
type InvalidGroup = (Value, &'static str);
fn invalid_groups() -> Vec<InvalidGroup> {
    vec![
        (
            json!([
                {"rule_source_group": "files", "rules": ["a.json"]}, server(json!("files"))
            ]),
            "is a rule source group",
        ),
        (
            json!([
                {"rule_group": "policies", "rules": [{"masks": "example.com"}]},
                server(json!([{"masks": {"not": {"rule_source_group": "policies"}}}]))
            ]),
            "contains policies with actions",
        ),
    ]
}
fn invalid_policy() -> Vec<InvalidGroup> {
    vec![
        (
            json!([server(
                json!([{"masks": {"rule_source_group": "block-all"}}])
            )]),
            "contains policies with actions",
        ),
        (
            json!([server(json!([{"masks": {"rule_source_group": "a.json"}}]))]),
            "unknown rule source group",
        ),
        (json!([server(json!("missing"))]), "unknown rule group"),
    ]
}
fn duplicates() -> Vec<InvalidGroup> {
    vec![
        (
            json!([
                {"rule_source_group": "same", "rules": ["a.json"]},
                {"rule_group": "same", "rules": [{"masks": "example.com"}]}
            ]),
            "duplicate or empty rule group name",
        ),
        (
            json!([{"rule_source_group": "block-all", "rules": ["a.json"]}]),
            "duplicate or empty rule group name",
        ),
        (
            json!([{"rule_source_group": "", "rules": ["a.json"]}]),
            "duplicate or empty rule group name",
        ),
    ]
}

mod locations;
#[test]
fn every_rule_location_anchors_discovers_and_compiles_inline_sources() {
    locations::all();
}
#[test]
fn inline_sources_in_string_configs_require_absolute_paths() {
    locations::string();
}
#[tokio::test]
async fn each_config_file_anchors_its_own_inline_and_group_sources() {
    locations::files().await;
}

#[test]
fn decoding_options_and_distinct_source_limits_apply_to_inline_sources() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("list.txt");
    std::fs::write(&path, "DOMAIN,example.com\n").unwrap();
    let mut source = RuleSource::from_path(path);
    source.behavior = Some(Behavior::Classical);
    let mut compiler = Compiler::default();
    load_source(&source, &mut compiler).unwrap();
    source.behavior = Some(Behavior::Domain);
    assert!(load_source(&source, &mut compiler).is_err());
    let path = dir.path().join("list.json");
    write_domains(&path, "example.com");
    let source = RuleSource::from_path(path.clone());
    let bytes = std::fs::read(&path).unwrap();
    let preloaded = Arc::new(load_memory(&source, &bytes, blake3::hash(&bytes), 0).unwrap());
    check_preloaded(dir.path(), &source, &preloaded);
    let mut compiler = Compiler::default();
    let first = load_source(&source, &mut compiler).unwrap();
    let second = load_source(&source, &mut compiler).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
}
fn check_preloaded(dir: &Path, source: &RuleSource, preloaded: &Arc<MemorySource>) {
    let mut compiler = Compiler::default();
    let mut memory = MemorySources::new();
    let paths: Vec<_> = (0..1024)
        .map(|index| dir.join(format!("preloaded-{index}.json")))
        .collect();
    for path in &paths {
        compiler.remote_files.insert(path.clone(), None);
        memory.insert(path.clone(), preloaded.clone());
    }
    compiler.memory = Some(memory);
    for path in &paths {
        load_source(&RuleSource::from_path(path.clone()), &mut compiler).unwrap();
    }
    assert_full(source, &mut compiler, preloaded, &paths[0]);
}
fn assert_full(
    source: &RuleSource,
    compiler: &mut Compiler,
    preloaded: &MemorySource,
    path: &Path,
) {
    assert!(
        load_source(source, compiler)
            .unwrap_err()
            .to_string()
            .contains("1024 distinct")
    );
    let cached = load_source(&RuleSource::from_path(path.to_owned()), compiler).unwrap();
    assert!(Arc::ptr_eq(&cached, &preloaded.predicate));
}
