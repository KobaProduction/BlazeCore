use super::*;
pub(super) async fn noop() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(86400))
        .unwrap();
    let (url, fixture) = serve(response(200, "", OLD)).await;
    let mut source = source(&url, &path);
    source.update_interval = Some("7d".into());
    let mut refresh = from_cache(&source, None);
    check_noop(&mut refresh, &resources).await;
    fixture.await.unwrap();
    check_next(&source, &refresh);
    assert_eq!(std::fs::read(&path).unwrap(), OLD);
}
fn from_cache(source: &RuleSource, previous: Option<&Refresh>) -> Refresh {
    build(
        source,
        cached_sources(std::slice::from_ref(source)),
        previous,
    )
}
fn build(source: &RuleSource, memory: MemorySources, previous: Option<&Refresh>) -> Refresh {
    Refresh::new(
        configs(source),
        &[inline_source(source)],
        memory,
        previous,
        None,
    )
    .unwrap()
}
async fn check_noop(refresh: &mut Refresh, resources: &Arc<ResourceScope>) {
    assert!(refresh.scheduled[0].due <= Instant::now());
    assert!(
        timeout(
            Duration::from_secs(2),
            refresh.changed(&DnsRegistry::new(resources), GlobalLimits::default())
        )
        .await
        .is_err()
    );
}
fn check_next(source: &RuleSource, refresh: &Refresh) {
    assert!(refresh.scheduled[0].due > Instant::now() + Duration::from_secs(3600));
    let next = build(source, refresh.memory.clone(), Some(refresh));
    assert_eq!(next.scheduled[0].due, refresh.scheduled[0].due);
    assert!(
        Refresh::new(Vec::new(), &[], Default::default(), Some(&next), None)
            .unwrap()
            .scheduled
            .is_empty()
    );
}
pub(super) fn inherit() {
    let dir = directory();
    let path = dir.path().join("cache.json");
    write_rule(&path, OLD);
    expire(&path);
    let mut source = source("https://example.com/first.json", &path);
    let mut previous = from_cache(&source, None);
    previous.scheduled[0].due = Instant::now() + Duration::from_secs(3600);
    previous.scheduled[0].failures = 3;
    let next = build(&source, previous.memory.clone(), Some(&previous));
    assert_eq!(next.scheduled[0].due, previous.scheduled[0].due);
    assert_eq!(next.scheduled[0].failures, 3);

    source.url = Some("https://example.com/second.json".into());
    let changed = from_cache(&source, Some(&previous));
    assert!(changed.scheduled[0].due <= Instant::now());
    assert_eq!(changed.scheduled[0].failures, 0);
}
fn expire(path: &Path) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
}

pub(super) async fn shape() {
    let resources = new_scope(GlobalLimits::default());
    timeout(Duration::from_secs(5), two_shapes(&resources))
        .await
        .unwrap();
}
async fn two_shapes(resources: &Arc<ResourceScope>) {
    let dir = directory();
    let path = dir.path().join("cache.json");
    write_rule(&path, OLD);
    // Accept-and-close avoids platform-dependent refusal of bound, non-listening ports.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let proxy = serde_json::json!({"address":address,"protocol":{"type":"socks"}});
    let pool = serde_json::json!({"pool":[proxy,proxy]});
    let mut source = source("http://127.0.0.1:9/rules.json", &path);
    let mut previous = None;
    for stages in [1, 2] {
        source.download.as_mut().unwrap().client_chain =
            serde_json::from_value(serde_json::json!(vec![pool.clone(); stages])).unwrap();
        let mut refresh = for_chain(&source, previous.as_ref());
        failed_download(&mut refresh.scheduled[0], &listener, resources).await;
        previous = Some(refresh);
    }
}
fn for_chain(source: &RuleSource, previous: Option<&Refresh>) -> Refresh {
    let resolved = inline_source(source);
    Refresh::new(
        configs(source),
        std::slice::from_ref(&resolved),
        cached_sources(std::slice::from_ref(&resolved)),
        previous,
        None,
    )
    .unwrap()
}
async fn failed_download(
    item: &mut Scheduled,
    listener: &TcpListener,
    resources: &Arc<ResourceScope>,
) {
    // Failed attempts retain rotation indices; changing the number of pools
    // must discard them before the next connection restores its counters.
    let dns = DnsRegistry::new(resources);
    let (result, ()) = tokio::join!(
        http::download(
            &item.source,
            &dns,
            GlobalLimits::default(),
            Limits::default(),
            &mut item.download,
        ),
        async {
            drop(listener.accept().await.unwrap());
        }
    );
    check_failure(result.unwrap_err());
}
fn check_failure(error: io::Error) {
    assert!(
        error
            .to_string()
            .contains("configured rule download chain failed"),
        "{error}"
    );
}
pub(super) fn age() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    File::open(&path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    let mut source = source("https://unused.invalid/rules.json", &path);
    source.update_interval = Some("1s".into());
    let memory = cached_sources(std::slice::from_ref(&source));
    source.update_interval = Some("2h".into());
    let refresh = build(&source, memory, None);
    let remaining = refresh.scheduled[0].due.duration_since(Instant::now());
    assert!(remaining > Duration::from_secs(3595));
    assert!(remaining <= Duration::from_secs(3600));
}

pub(super) async fn candidate() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    for body in [OLD, VALID] {
        let (url, fixture) = serve(response(200, "", body)).await;
        let source = source(&url, &path);
        let result = invalid_config(&source, &resources).await;
        fixture.await.unwrap();
        check_validation(body, result);
        assert_preserved(&path, &original);
    }
}
async fn invalid_config(source: &RuleSource, resources: &Arc<ResourceScope>) -> io::Result<bool> {
    let mut config = configs(source);
    config.push(
        serde_json::from_value(serde_json::json!({
            "rule_group": "invalid", "rules": [{"masks": {"ip_cidr": ["not an IP"]}}]
        }))
        .unwrap(),
    );
    refresh_once(
        &inline_source(source),
        &config,
        &mut cached_sources(std::slice::from_ref(source)),
        None,
        resources,
    )
    .await
}
fn check_validation(body: &[u8], result: io::Result<bool>) {
    if body == OLD {
        assert!(!result.unwrap());
    } else {
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with("download rejected by whole configuration validation:"),
            "{error}"
        );
        assert!(error.contains("IP"), "{error}");
        assert!(!error.contains("QUERY_SECRET"), "{error}");
    }
}
pub(super) async fn runtime() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let (first, second, memory) = retained_pair(dir.path());
    let config = shared(dir.path(), &first, &second);
    let validated = validate_memory(config.clone(), memory.clone(), &resources)
        .await
        .unwrap();
    let predicates = predicates(&validated);
    assert!(Arc::ptr_eq(&predicates[0], &predicates[1]));
    assert!(!Arc::ptr_eq(&predicates[0], &predicates[2]));
    assert_eq!(
        std::fs::read(&first.path).unwrap(),
        b"SRS invalid old cache"
    );

    std::fs::remove_file(&second.path).unwrap();
    check_missing(config, memory, &second, &resources).await;
}
fn retained_pair(dir: &Path) -> (RuleSource, RuleSource, MemorySources) {
    let mut first = source("https://example.com/first.json", &dir.join("first.txt"));
    first.format = None;
    let second = source("https://example.com/second.json", &dir.join("second.json"));
    write_rule(&first.path, b"SRS invalid old cache");
    write_rule(&second.path, OLD);
    let memory = MemorySources::from([
        (
            first.path.clone(),
            Arc::new(crate::rule_set::load_memory(&first, VALID, blake3::hash(VALID), 0).unwrap()),
        ),
        (second.path.clone(), load_cached(&second, None, 0).unwrap()),
    ]);
    (first, second, memory)
}
fn shared(dir: &Path, first: &RuleSource, second: &RuleSource) -> Vec<Config> {
    serde_json::from_value(serde_json::json!([
        {"global_settings": {"rule_cache_dir": dir}},
        {"rule_source_group": "shared", "rules": [first]},
        {"address": "127.0.0.1:0", "protocol": {"type": "socks"}, "rules": [
            {"masks": first, "action": "block"},
            {"masks": {"rule_source_group": "shared"}, "action": "block"},
            {"masks": second, "action": "block"}
        ]}
    ]))
    .unwrap()
}
async fn check_missing(
    config: Vec<Config>,
    memory: MemorySources,
    second: &RuleSource,
    resources: &Arc<ResourceScope>,
) {
    validate_memory(config.clone(), memory.clone(), resources)
        .await
        .unwrap();
    write_rule(&second.path, VALID);
    let mut incomplete = memory;
    incomplete.remove(&second.path);
    for memory in [incomplete, MemorySources::new()] {
        let error = validate_memory(config.clone(), memory, resources)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("remote rules unavailable in memory"),
            "{error}"
        );
    }
}
