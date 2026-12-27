use super::*;
struct RefreshFixture<'a> {
    resources: &'a Arc<ResourceScope>,
    remote: RuleSource,
    lease: Arc<CacheLease>,
    config: Vec<Config>,
    memory: MemorySources,
}
impl RefreshFixture<'_> {
    async fn refresh(&mut self) -> io::Result<bool> {
        refresh_once(
            &inline_source(&self.remote),
            &self.config,
            &mut self.memory,
            Some(self.lease.clone()),
            self.resources,
        )
        .await
    }
    async fn retry_save(&mut self, original: &Metadata, trap: &Path) -> Arc<MemorySource> {
        assert!(self.refresh().await.unwrap());
        let path = &self.remote.path;
        assert_eq!(self.memory[path].digest, blake3::hash(VALID));
        assert_eq!(std::fs::read(path).unwrap(), OLD);
        assert_eq!(stamp(&std::fs::metadata(path).unwrap()), stamp(original));
        assert_eq!(std::fs::read(trap).unwrap(), b"untouched");
        let loaded = self.memory[path].clone();
        std::fs::remove_file(stage_path(path)).unwrap();
        assert!(!self.refresh().await.unwrap());
        self.assert_saved(&loaded);
        assert!(self.refresh().await.is_err());
        loaded
    }
    fn assert_saved(&self, loaded: &Arc<MemorySource>) {
        assert!(Arc::ptr_eq(loaded, &self.memory[&self.remote.path]));
        assert_eq!(std::fs::read(&self.remote.path).unwrap(), VALID);
    }
    async fn check_retained(self, loaded: Arc<MemorySource>) {
        let Self {
            remote,
            config,
            memory,
            resources,
            lease,
        } = self;
        let path = remote.path;
        std::fs::remove_file(&path).unwrap();
        let (_, retained) = super::super::bootstrap(config, &[], memory, Some(lease), resources)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&loaded, &retained[&path]));
        assert!(!path.exists());
    }
}
pub(super) async fn retry() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut case = retry_fixture(&listener, &path, &resources);
    let trap = dir.path().join("untouched");
    write_rule(&trap, b"untouched");
    symlink(&trap, stage_path(&path)).unwrap();
    let fixture = tokio::spawn(serve_retry(listener));

    let loaded = case.retry_save(&original, &trap).await;
    fixture.await.unwrap();
    case.assert_saved(&loaded);
    case.check_retained(loaded).await;
}
fn retry_fixture<'a>(
    listener: &TcpListener,
    path: &Path,
    resources: &'a Arc<ResourceScope>,
) -> RefreshFixture<'a> {
    let remote = source(
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        path,
    );
    let config = configs(&remote);
    let memory = cached_sources(std::slice::from_ref(&remote));
    let lease = Arc::new(cache_lease(path.parent().unwrap()).unwrap());
    RefreshFixture {
        resources,
        remote,
        lease,
        config,
        memory,
    }
}
async fn serve_retry(listener: TcpListener) {
    for body in [VALID, VALID, b"invalid data".as_slice()] {
        let (mut stream, _) = listener.accept().await.unwrap();
        request(&mut stream).await;
        stream.write_all(&response(200, "", body)).await.unwrap();
    }
}
async fn load(
    config: Vec<Config>,
    lease: Arc<CacheLease>,
    resources: &Arc<ResourceScope>,
) -> (Vec<Config>, MemorySources) {
    super::super::bootstrap(config, &[], Default::default(), Some(lease), resources)
        .await
        .unwrap()
}
pub(super) async fn unavailable() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    let trap = dir.path().join("untouched");
    write_rule(&trap, b"untouched");
    symlink(&trap, stage_path(&path)).unwrap();
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let remote = source(&url, &path);
    let lease = Arc::new(cache_lease(dir.path()).unwrap());
    let (config, memory) = load(configs(&remote), lease, &resources).await;
    fixture.await.unwrap();
    assert_eq!(memory[&path].digest, blake3::hash(VALID));
    assert_unavailable(config, memory, &resources, &path, &trap).await;
}
async fn assert_unavailable(
    config: Vec<Config>,
    memory: MemorySources,
    resources: &Arc<ResourceScope>,
    path: &Path,
    trap: &Path,
) {
    validate_memory(config.clone(), memory, resources)
        .await
        .unwrap();
    assert!(crate::config::compile_configs(config).await.is_err());
    assert!(!path.exists());
    assert_eq!(std::fs::read(trap).unwrap(), b"untouched");
    assert!(stage_path(path).is_symlink());
}
pub(super) async fn lost() {
    let resources = new_scope(GlobalLimits::default());
    for replace_root in [false, true] {
        let dir = directory();
        let root = dir.path().join("cache");
        create_cache_directory(&root).unwrap();
        let (url, fixture) = serve(response(200, "", VALID)).await;
        let mut case = prepare_pair(&root, &url, &resources).await;
        let other = case.memory[&case.second.path].clone();
        let _replacement = case.replace(&root, replace_root);
        case.refresh().await;
        fixture.await.unwrap();
        case.check(other);
    }
}
struct Pair<'a> {
    first: RuleSource,
    second: RuleSource,
    lease: Arc<CacheLease>,
    memory: MemorySources,
    config: Vec<Config>,
    resources: &'a Arc<ResourceScope>,
}
async fn prepare_pair<'a>(root: &Path, url: &str, resources: &'a Arc<ResourceScope>) -> Pair<'a> {
    let first = source(url, &root.join("first.json"));
    let url = "https://unused.invalid/second.json";
    let second = source(url, &root.join("second.json"));
    write_rule(&first.path, OLD);
    write_rule(&second.path, OLD);
    let mut config = configs(&first);
    config.extend(configs(&second).into_iter().skip(1));
    let lease = Arc::new(cache_lease(root).unwrap());
    let (_, memory) = load(config.clone(), lease.clone(), resources).await;
    Pair {
        first,
        second,
        lease,
        memory,
        config,
        resources,
    }
}
impl Pair<'_> {
    fn replace(&self, root: &Path, replace_root: bool) -> CacheLease {
        if replace_root {
            std::fs::rename(root, root.parent().unwrap().join("original")).unwrap();
            create_cache_directory(root).unwrap();
        } else {
            std::fs::remove_file(root.join("owner.lock")).unwrap();
        }
        let replacement = cache_lease(root).unwrap();
        write_rule(&self.first.path, b"replacement namespace");
        write_rule(&self.second.path, b"replacement namespace");
        replacement
    }
    async fn refresh(&mut self) {
        assert!(
            refresh_once(
                &inline_source(&self.first),
                &self.config,
                &mut self.memory,
                Some(self.lease.clone()),
                self.resources
            )
            .await
            .unwrap()
        );
    }
    fn check(&self, other: Arc<MemorySource>) {
        assert_eq!(self.memory[&self.first.path].digest, blake3::hash(VALID));
        assert!(Arc::ptr_eq(&other, &self.memory[&self.second.path]));
        assert_eq!(
            std::fs::read(&self.first.path).unwrap(),
            b"replacement namespace"
        );
        assert_eq!(
            std::fs::read(&self.second.path).unwrap(),
            b"replacement namespace"
        );
        assert!(!stage_path(&self.first.path).exists());
    }
}
async fn shared_predicates(
    config: &[Config],
    memory: &MemorySources,
    resources: &Arc<ResourceScope>,
) -> Vec<Arc<crate::rules::Predicate>> {
    let validated = validate_memory(config.to_vec(), memory.clone(), resources)
        .await
        .unwrap();
    predicates(&validated)
}
pub(super) async fn shared() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let local = dir.path().join("local.json");
    write_rule(&local, OLD);
    let (config, memory) = mixed(&local);
    let first = shared_predicates(&config, &memory, &resources).await;
    let second = shared_predicates(&config, &memory, &resources).await;
    assert!(Arc::ptr_eq(&first[0], &first[1]));
    assert!(Arc::ptr_eq(&first[0], &second[0]));
    assert!(!Arc::ptr_eq(&first[0], &first[2]));
    std::fs::remove_file(local).unwrap();
    assert!(validate_memory(config, memory, &resources).await.is_err());
}
fn mixed(local: &Path) -> (Vec<Config>, MemorySources) {
    let mut config = memory_configs(&source("https://example.com/rules.json", Path::new("")));
    let remote = crate::rule_set::remote_sources(&mut config)
        .unwrap()
        .remove(0);
    let loaded =
        Arc::new(crate::rule_set::load_memory(&remote, OLD, blake3::hash(OLD), 0).unwrap());
    let memory = MemorySources::from([(remote.path, loaded)]);
    let Config::Server(server) = &mut config[0] else {
        panic!("expected server")
    };
    let first = server.rules.iter().next().unwrap().clone();
    let local_rule =
        serde_json::from_value(serde_json::json!({"path": local, "action": "block"})).unwrap();
    server.rules = crate::option_util::NoneOrSome::Some(vec![first.clone(), first, local_rule]);
    (config, memory)
}
