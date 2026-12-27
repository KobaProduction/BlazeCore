use super::*;
const PAYLOAD: &[u8] = b"payload: [new.example]\n";
fn fixture_data() -> Vec<u8> {
    let domains: Vec<_> = (0..10_000)
        .map(|index| format!("{index:05}.{}.example", "x".repeat(48)))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "version": 1, "rules": [{"domain": domains}]
    }))
    .unwrap()
}
fn group(dir: &Path, sources: Vec<RuleSource>) -> Vec<Config> {
    vec![
        cache_config(dir.to_path_buf()),
        Config::RuleSourceGroup(crate::config::RuleSourceGroup {
            rule_source_group: "remote".into(),
            rules: sources
                .into_iter()
                .map(crate::rules::Expression::Source)
                .collect(),
        }),
    ]
}
fn yaml_source(url: &str, dir: &Path) -> RuleSource {
    let mut second = source(url, &dir.join("second.yaml"));
    second.format = Some(crate::rule_set::Format::MihomoYaml);
    second.behavior = Some(crate::rule_set::Behavior::Domain);
    second
}
pub(super) async fn aggregate() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rules.json", listener.local_addr().unwrap());
    let cached = source(&url, &dir.path().join("cached.json"));
    let first = source(&url, &dir.path().join("first.json"));
    let second = yaml_source(&url, dir.path());
    let body = fixture_data();
    let loaded =
        Arc::new(crate::rule_set::load_memory(&cached, &body, blake3::hash(&body), 0).unwrap());
    write_rule(&cached.path, &body);
    let original = std::fs::metadata(&cached.path).unwrap();
    let mut sources = vec![cached.clone(), first.clone(), second.clone()];
    let previous = seed(dir.path(), &url, &mut sources, &loaded);
    let fixture = tokio::spawn(serve_pair(listener, body));
    bootstrap_overflow(group(dir.path(), sources), previous, &resources, fixture).await;
    check_files(&first, &cached, &second, loaded.digest, &original);
}
fn seed(
    dir: &Path,
    url: &str,
    sources: &mut Vec<RuleSource>,
    loaded: &Arc<MemorySource>,
) -> MemorySources {
    let capacity = available(loaded);
    let mut previous = MemorySources::new();
    // Shared predicates exercise the aggregate limit without allocating 512 MiB.
    for index in 0..capacity - 1 {
        let retained = source(url, &dir.join(format!("retained-{index:04}.json")));
        previous.insert(retained.path.clone(), loaded.clone());
        sources.push(retained);
    }
    previous
}
fn available(loaded: &MemorySource) -> usize {
    let retained_bytes = loaded.retained_bytes();
    assert!(retained_bytes > 0);
    let mut budget = crate::rules::Compiler::default();
    budget
        .charge(crate::rule_set::YAML_PARSER_SCRATCH_BYTES, 0)
        .unwrap();
    let mut capacity = 0;
    while budget.charge(retained_bytes, 0).is_ok() {
        capacity += 1;
    }
    assert!((3..1024).contains(&capacity));
    capacity
}
async fn serve_pair(listener: TcpListener, body: Vec<u8>) {
    for body in [body.as_slice(), b"payload: [new.example]\n"] {
        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        request(&mut stream).await;
        stream.write_all(&response(200, "", body)).await.unwrap();
    }
}
async fn bootstrap_overflow(
    config: Vec<Config>,
    previous: MemorySources,
    resources: &Arc<ResourceScope>,
    fixture: tokio::task::JoinHandle<()>,
) {
    let error = super::super::bootstrap(config, &[], previous, None, resources)
        .await
        .err()
        .unwrap();
    fixture.await.unwrap();
    assert!(
        error
            .to_string()
            .contains("download failed BlazeCore rule validation"),
        "{error}"
    );
}
fn check_files(
    first: &RuleSource,
    cached: &RuleSource,
    second: &RuleSource,
    digest: blake3::Hash,
    original: &Metadata,
) {
    assert_eq!(blake3::hash(&std::fs::read(&first.path).unwrap()), digest);
    assert_eq!(
        stamp(&std::fs::metadata(&cached.path).unwrap()),
        stamp(original)
    );
    assert!(!second.path.exists());
    assert!(!stage_path(&second.path).exists());
    assert!(
        !second
            .path
            .parent()
            .unwrap()
            .join("second.yaml.blazecore-update.lock")
            .exists()
    );
}
fn retained_budget_source() -> (RuleSource, Arc<MemorySource>, usize) {
    let body = fixture_data();
    let retained = source(
        "https://retained.invalid/rules.json",
        Path::new("/unused.json"),
    );
    let loaded =
        Arc::new(crate::rule_set::load_memory(&retained, &body, blake3::hash(&body), 0).unwrap());
    let bytes = loaded.retained_bytes();
    assert!((1..crate::rule_set::YAML_PARSER_SCRATCH_BYTES).contains(&bytes));
    let mut budget = crate::rules::Compiler::default();
    budget
        .charge(crate::rule_set::YAML_PARSER_SCRATCH_BYTES, 0)
        .unwrap();
    let count = (1..1024)
        .find(|_| budget.charge(bytes, 0).is_err())
        .unwrap();
    (retained, loaded, count)
}

pub(super) async fn remote() {
    let resources = new_scope(GlobalLimits::default());
    let (retained, loaded, count) = retained_budget_source();
    for mode in ["download", "cache", "refresh"] {
        let dir = directory();
        let (url, fixture) = serve(response(200, "", b"payload: [new.example]\n")).await;
        let mut remote = source(&url, &dir.path().join("a.yaml"));
        remote.format = Some(crate::rule_set::Format::MihomoYaml);
        remote.behavior = Some(crate::rule_set::Behavior::Domain);
        let (config, memory) = scratch_inputs(&remote, &retained, &loaded, count);
        check_remote(mode, &remote, config, memory, &resources).await;
        fixture.await.unwrap();
    }
}
fn scratch_inputs(
    remote: &RuleSource,
    retained: &RuleSource,
    loaded: &Arc<MemorySource>,
    count: usize,
) -> (Vec<Config>, MemorySources) {
    let dir = remote.path.parent().unwrap();
    let mut sources = vec![remote.clone()];
    let mut memory = MemorySources::new();
    for index in 0..count {
        let mut source = retained.clone();
        source.path = dir.join(format!("z-{index:04}.json"));
        memory.insert(source.path.clone(), loaded.clone());
        sources.push(source);
    }
    (group(dir, sources), memory)
}
async fn check_remote(
    mode: &str,
    remote: &RuleSource,
    configs: Vec<Config>,
    memory: MemorySources,
    resources: &Arc<ResourceScope>,
) {
    if mode != "download" {
        write_rule(&remote.path, b"payload: [old.example]\n");
    }
    let before = std::fs::metadata(&remote.path).ok().map(|m| stamp(&m));
    let error = if mode == "refresh" {
        refresh_error(remote, &configs, memory, resources).await
    } else {
        super::super::bootstrap(configs, &[], memory, None, resources)
            .await
            .err()
            .unwrap()
    };
    assert_rejected(error, mode);
    assert_eq!(
        std::fs::metadata(&remote.path).ok().map(|m| stamp(&m)),
        before
    );
    assert_no_cache(mode, remote);
}
async fn refresh_error(
    remote: &RuleSource,
    configs: &[Config],
    mut memory: MemorySources,
    resources: &Arc<ResourceScope>,
) -> io::Error {
    let previous = load_cached(remote, None, 0).unwrap();
    memory.insert(remote.path.clone(), previous.clone());
    let result = refresh_once(
        &inline_source(remote),
        configs,
        &mut memory,
        None,
        resources,
    )
    .await;
    assert!(Arc::ptr_eq(&previous, &memory[&remote.path]));
    result.unwrap_err()
}
fn assert_rejected(error: io::Error, mode: &str) {
    assert!(
        error
            .to_string()
            .contains("download failed BlazeCore rule validation"),
        "{mode}: {error}"
    );
}
fn assert_no_cache(mode: &str, remote: &RuleSource) {
    if mode != "download" {
        assert_eq!(
            std::fs::read(&remote.path).unwrap(),
            b"payload: [old.example]\n"
        );
    }
    assert!(!stage_path(&remote.path).exists());
    assert!(
        !remote
            .path
            .parent()
            .unwrap()
            .join("a.yaml.blazecore-update.lock")
            .exists()
    );
}
pub(super) async fn local() {
    let (retained, loaded, count) = retained_budget_source();
    let dir = directory();
    let local_dir = directory();
    let local_path = local_dir.path().join("local.yaml");
    write_rule(&local_path, b"payload: [local.example]\n");
    let mut local = RuleSource::from_path(local_path);
    local.behavior = Some(crate::rule_set::Behavior::Domain);

    for retained_count in [count - 1, count] {
        let (config, memory) = mixed(dir.path(), &retained, &loaded, &local, retained_count);
        let result = crate::config::compile_configs_with_memory(config, Some(memory)).await;
        assert_compile_result(result, retained_count == count);
    }
}
fn assert_compile_result<T>(result: io::Result<T>, exceeded: bool) {
    if exceeded {
        let error = result.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("rule compilation budget exceeded"),
            "{error}"
        );
    } else {
        result.unwrap();
    }
}
fn mixed(
    dir: &Path,
    retained: &RuleSource,
    loaded: &Arc<MemorySource>,
    local: &RuleSource,
    retained_count: usize,
) -> (Vec<Config>, MemorySources) {
    let mut memory = MemorySources::new();
    let mut rules = vec![crate::rules::Expression::Source(local.clone())];
    for index in 0..retained_count {
        let mut source = retained.clone();
        source.path = dir.join(format!("remote-{index:04}.json"));
        memory.insert(source.path.clone(), loaded.clone());
        // Repeated references must not charge the same source twice.
        rules.push(crate::rules::Expression::Source(source.clone()));
        rules.push(crate::rules::Expression::Source(source));
    }
    let config = vec![
        cache_config(dir.into()),
        Config::RuleSourceGroup(crate::config::RuleSourceGroup {
            rule_source_group: "mixed".into(),
            rules,
        }),
    ];
    (config, memory)
}
pub(super) async fn replacement() {
    let resources = new_scope(GlobalLimits::default());
    let (retained, loaded, count) = retained_budget_source();
    for identical in [false, true] {
        let dir = directory();
        let (url, fixture) = serve(response(200, "", PAYLOAD)).await;
        let mut remote = source(&url, &dir.path().join("rules.yaml"));
        remote.format = Some(crate::rule_set::Format::MihomoYaml);
        remote.behavior = Some(crate::rule_set::Behavior::Domain);
        let previous = load_previous(&remote, identical);
        let retained_count = if identical { count } else { count - 1 };
        check_seed(&remote, &previous, &loaded, retained_count, identical);
        let (config, mut memory) = retained_group(&remote, retained_count, &retained, &loaded);
        memory.insert(remote.path.clone(), previous.clone());
        let changed = run_refresh(&remote, &config, &mut memory, &resources).await;
        assert_eq!(changed, !identical);
        fixture.await.unwrap();
        assert_reused(&remote, &previous, &memory, identical);
    }
}
fn check_seed(
    remote: &RuleSource,
    previous: &MemorySource,
    loaded: &MemorySource,
    retained_count: usize,
    identical: bool,
) {
    let seed = retained_count * loaded.retained_bytes();
    if !identical {
        assert!(previous.retained_bytes() > loaded.retained_bytes());
        assert!(crate::rule_set::load_memory(remote, PAYLOAD, blake3::hash(PAYLOAD), seed).is_ok());
    }
    assert_overflow(remote, seed + previous.retained_bytes());
}
async fn run_refresh(
    remote: &RuleSource,
    config: &[Config],
    memory: &mut MemorySources,
    resources: &Arc<ResourceScope>,
) -> bool {
    refresh_once(&inline_source(remote), config, memory, None, resources)
        .await
        .unwrap()
}
fn assert_reused(
    remote: &RuleSource,
    previous: &Arc<MemorySource>,
    memory: &MemorySources,
    identical: bool,
) {
    assert_eq!(Arc::ptr_eq(previous, &memory[&remote.path]), identical);
    assert_eq!(memory[&remote.path].digest, blake3::hash(PAYLOAD));
    // Persistence is retried even when the predicate was reused without decoding.
    assert_eq!(std::fs::read(&remote.path).unwrap(), PAYLOAD);
    assert!(!stage_path(&remote.path).exists());
}
fn assert_overflow(remote: &RuleSource, seed: usize) {
    assert!(crate::rule_set::load_memory(remote, PAYLOAD, blake3::hash(PAYLOAD), seed).is_err());
}
fn retained_group(
    remote: &RuleSource,
    retained_count: usize,
    retained: &RuleSource,
    loaded: &Arc<MemorySource>,
) -> (Vec<Config>, MemorySources) {
    let mut sources = vec![remote.clone()];
    let mut memory = MemorySources::new();
    let dir = remote.path.parent().unwrap();
    for index in 0..retained_count {
        let mut source = retained.clone();
        source.path = dir.join(format!("retained-{index:04}.json"));
        memory.insert(source.path.clone(), loaded.clone());
        sources.push(source);
    }
    (group(dir, sources), memory)
}
fn load_previous(remote: &RuleSource, identical: bool) -> Arc<MemorySource> {
    let old_body = if identical {
        PAYLOAD.to_vec()
    } else {
        let domains: Vec<_> = (0..30_000)
            .map(|index| format!("{index:05}.{}.example", "x".repeat(48)))
            .collect();
        serde_yaml::to_string(&serde_json::json!({"payload": domains}))
            .unwrap()
            .into_bytes()
    };
    Arc::new(crate::rule_set::load_memory(remote, &old_body, blake3::hash(&old_body), 0).unwrap())
}
