use super::*;
pub(super) async fn reuse() {
    let resources = new_scope(GlobalLimits::default());
    let (url, fixture) = serve(response(200, "", OLD)).await;
    let remote = source(&url, Path::new(""));
    let (config, memory) = load(memory_configs(&remote), &resources).await;
    fixture.await.unwrap();
    assert_eq!(memory.len(), 1);
    let first = memory.values().next().unwrap().clone();
    let (config, reused) = super::super::bootstrap(config, &[], memory, None, &resources)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, reused.values().next().unwrap()));
    check_schedule(config, &reused, &resources).await;
    replace_url(reused, &first, &resources).await;
}
async fn replace_url(
    reused: MemorySources,
    first: &Arc<MemorySource>,
    resources: &Arc<ResourceScope>,
) {
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let changed = source(&url, Path::new(""));
    let (_, replaced) =
        super::super::bootstrap(memory_configs(&changed), &[], reused, None, resources)
            .await
            .unwrap();
    fixture.await.unwrap();
    assert_eq!(replaced.len(), 1);
    assert!(!Arc::ptr_eq(first, replaced.values().next().unwrap()));
}
async fn load(config: Vec<Config>, resources: &Arc<ResourceScope>) -> (Vec<Config>, MemorySources) {
    super::super::bootstrap(config, &[], Default::default(), None, resources)
        .await
        .unwrap()
}
async fn check_schedule(
    config: Vec<Config>,
    reused: &MemorySources,
    resources: &Arc<ResourceScope>,
) {
    let validated = validate_memory(config.clone(), reused.clone(), resources)
        .await
        .unwrap();
    let refresh = Refresh::new(
        config.clone(),
        &validated.remote_rules,
        reused.clone(),
        None,
        None,
    )
    .unwrap();
    assert!(refresh.scheduled[0].due > Instant::now() + Duration::from_secs(23 * 3600));
}
pub(super) async fn validation() {
    let resources = new_scope(GlobalLimits::default());
    for (body, valid_config) in [(OLD, false), (VALID, false), (VALID, true)] {
        check_candidate(body, valid_config, &resources).await;
    }
}
async fn check_candidate(body: &[u8], valid_config: bool, resources: &Arc<ResourceScope>) {
    let (url, fixture) = serve(response(200, "", body)).await;
    let mut config = memory_configs(&source(&url, Path::new("")));
    let source = crate::rule_set::remote_sources(&mut config)
        .unwrap()
        .remove(0);
    let original = old_source(&source);
    let mut memory = MemorySources::from([(source.path.clone(), original.clone())]);
    if !valid_config {
        invalidate(&mut config);
    }
    let result = refresh_candidate(&source, &config, &mut memory, resources).await;
    fixture.await.unwrap();
    let current = memory.get(&source.path).unwrap();
    assert_candidate(result, current, body, valid_config);
    assert_eq!(
        Arc::ptr_eq(&original, current),
        body == OLD || !valid_config
    );
}
fn invalidate(config: &mut Vec<Config>) {
    config.push(
        serde_json::from_value(serde_json::json!({
            "rule_group": "invalid", "rules": [{"masks": {"ip_cidr": ["invalid"]}}]
        }))
        .unwrap(),
    );
}
async fn refresh_candidate(
    source: &RuleSource,
    config: &[Config],
    memory: &mut MemorySources,
    resources: &Arc<ResourceScope>,
) -> io::Result<bool> {
    refresh_once(&inline_source(source), config, memory, None, resources).await
}
fn assert_candidate(
    result: io::Result<bool>,
    current: &MemorySource,
    body: &[u8],
    valid_config: bool,
) {
    if body == OLD {
        assert!(!result.unwrap());
    } else if valid_config {
        assert!(result.unwrap());
        assert_eq!(current.digest, blake3::hash(VALID));
    } else {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("whole configuration validation")
        );
    }
}
pub(super) async fn replaced() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let root = dir.path().join("cache");
    create_cache_directory(&root).unwrap();
    let (first, second, lease, memory) = open_pair(&root);
    let mut config = configs(&first);
    config.extend(configs(&second).into_iter().skip(1));
    let original = validate_memory(config.clone(), memory.clone(), &resources)
        .await
        .unwrap();
    let moved = dir.path().join("moved");
    let _other = replace_root(&root, &moved, &first, &second);
    let reused = reuse_pair(&config, &memory, &lease, &second, &resources).await;
    assert_shared(&config, reused, &lease, &original, &resources).await;
    assert_lost(&first, &second, lease).await;
    // Offline checks remain independent of a daemon's runtime lease.
    crate::config::compile_configs(config).await.unwrap();
    assert!(!moved.join("a.json.blazecore-update.tmp").exists());
}
fn open_pair(root: &Path) -> (RuleSource, RuleSource, Arc<CacheLease>, MemorySources) {
    let first = source("https://unused.invalid/a.json", &root.join("a.json"));
    let second = source("https://unused.invalid/b.json", &root.join("b.json"));
    write_rule(&first.path, OLD);
    write_rule(&second.path, OLD);
    let lease = Arc::new(cache_lease(root).unwrap());
    let memory = MemorySources::from([
        (
            first.path.clone(),
            load_cached(&first, Some(&lease), 0).unwrap(),
        ),
        (
            second.path.clone(),
            load_cached(&second, Some(&lease), 0).unwrap(),
        ),
    ]);
    (first, second, lease, memory)
}
fn replace_root(root: &Path, moved: &Path, first: &RuleSource, second: &RuleSource) -> CacheLease {
    std::fs::rename(root, moved).unwrap();
    create_cache_directory(root).unwrap();
    write_rule(&first.path, VALID);
    write_rule(&second.path, VALID);
    cache_lease(root).unwrap()
}
async fn reuse_pair(
    config: &[Config],
    memory: &MemorySources,
    lease: &Arc<CacheLease>,
    second: &RuleSource,
    resources: &Arc<ResourceScope>,
) -> MemorySources {
    let (_, reused) = super::super::bootstrap(
        config.to_vec(),
        &[],
        memory.clone(),
        Some(lease.clone()),
        resources,
    )
    .await
    .unwrap();
    assert!(Arc::ptr_eq(&reused[&second.path], &memory[&second.path]));
    reused
}
async fn assert_shared(
    config: &[Config],
    reused: MemorySources,
    lease: &Arc<CacheLease>,
    original: &ValidatedConfigs,
    resources: &Arc<ResourceScope>,
) {
    let validated = validate_memory(config.to_vec(), reused.clone(), resources)
        .await
        .unwrap();
    Refresh::new(
        config.to_vec(),
        &validated.remote_rules,
        reused,
        None,
        Some(lease.clone()),
    )
    .unwrap();
    assert!(Arc::ptr_eq(
        &predicates(&validated)[0],
        &predicates(original)[0]
    ));
}
async fn assert_lost(first: &RuleSource, second: &RuleSource, lease: Arc<CacheLease>) {
    let error = Install::save(&first.path, OLD.to_vec(), blake3::hash(OLD), Some(lease))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("lease lost"), "{error}");
    assert_eq!(std::fs::read(&first.path).unwrap(), VALID);
    assert_eq!(std::fs::read(&second.path).unwrap(), VALID);
}
pub(super) async fn additional() {
    let resources = new_scope(GlobalLimits::default());
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let first = source("https://unused.invalid/a.json", Path::new(""));
    let second = source(&url, Path::new(""));
    let mut config = memory_configs(&first);
    config.extend(memory_configs(&second));
    let sources = crate::rule_set::remote_sources(&mut config).unwrap();
    let (first, second) = (find(&sources, &first), find(&sources, &second));
    let original = old_source(first);
    let mut memory = MemorySources::from([(first.path.clone(), original.clone())]);
    let changed = refresh_candidate(second, &config, &mut memory, &resources)
        .await
        .unwrap();
    assert!(changed);
    fixture.await.unwrap();
    assert_eq!(memory.len(), 2);
    assert!(Arc::ptr_eq(&original, &memory[&first.path]));
    assert_eq!(memory[&second.path].digest, blake3::hash(VALID));
}
fn old_source(first: &RuleSource) -> Arc<MemorySource> {
    Arc::new(crate::rule_set::load_memory(first, OLD, blake3::hash(OLD), 0).unwrap())
}
fn find<'a>(sources: &'a [RuleSource], rule: &RuleSource) -> &'a RuleSource {
    sources
        .iter()
        .find(|source| source.url == rule.url)
        .unwrap()
}
pub(super) async fn pathless() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let remote = source(&url, Path::new(""));
    let mut config = memory_configs(&remote);
    config.insert(0, cache_config(dir.path().to_path_buf()));
    let (config, memory) = load(config, &resources).await;
    fixture.await.unwrap();
    assert_eq!(memory.len(), 1);
    let mut copy = config.clone();
    let sources = crate::rule_set::remote_sources(&mut copy).unwrap();
    assert_eq!(sources[0].path.parent().unwrap(), dir.path());
    assert_eq!(std::fs::read(&sources[0].path).unwrap(), VALID);
    assert!(!sources[0].path.to_string_lossy().contains("http"));
    restart(config).await;
}
async fn restart(config: Vec<Config>) {
    let restarted_resources = new_scope(GlobalLimits::default());
    let (restarted, memory) =
        super::super::bootstrap(config, &[], Default::default(), None, &restarted_resources)
            .await
            .unwrap();
    assert_eq!(memory.len(), 1);
    crate::config::compile_configs(restarted).await.unwrap();
}
