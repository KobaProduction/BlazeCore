use super::*;
use crate::control::selection::{SelectionOwner, SelectorDefinition};
pub(super) async fn named() {
    let resources = new_scope(GlobalLimits::default());
    for persisted in [false, true] {
        let dir = directory();
        let cache = dir.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = cache.join("cache.json");
        write_rule(&path, OLD);
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let fixture = tokio::spawn(serve_proxy(proxy));
        let config = named_config(&path, &trap, dir.path(), proxy_address, persisted);
        let (validated, mut control) = prepare(&config).await;
        check_refresh(&validated.remote_rules[0], &config, &resources, fixture).await;
        assert_no_direct(&trap, &path).await;
        control.shutdown().await;
    }
}
async fn serve_proxy(proxy: TcpListener) {
    serve_first(&proxy).await;
}
async fn serve_first(proxy: &TcpListener) {
    let (mut stream, _) = proxy.accept().await.unwrap();
    let connect = socks_connect(&mut stream).await;
    assert_eq!(&connect[..4], &[5, 1, 0, 1]);
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    request(&mut stream).await;
    stream.write_all(&response(200, "", VALID)).await.unwrap();
}
fn named_config(
    path: &Path,
    trap: &TcpListener,
    dir: &Path,
    proxy_address: std::net::SocketAddr,
    persisted: bool,
) -> Vec<Config> {
    let mut config = download_config(path, trap, "fetch");
    if persisted {
        persist(dir, &mut config);
    }
    config.insert(0, serde_json::from_value(serde_json::json!({"client_group": "fetch", "type": "selector", "default": if persisted { "DIRECT" } else { "working" }, "client_proxies": [
        "direct",
        {"name": "working", "address": proxy_address.to_string(), "protocol": {"type": "socks"}}
    ]})).unwrap());
    config
}
fn download_config(path: &Path, trap: &TcpListener, chain: &str) -> Vec<Config> {
    let mut source = source(
        &format!("http://{}/rules", trap.local_addr().unwrap()),
        path,
    );
    source.download.as_mut().unwrap().client_chain =
        serde_json::from_value(serde_json::json!(chain)).unwrap();
    configs(&source)
}
fn persist(dir: &Path, config: &mut Vec<Config>) {
    let store = dir.join("selections.json");
    let mut owner = SelectionOwner::new(Some(&store)).unwrap();
    let view = owner
        .prepare(std::collections::BTreeMap::from([(
            "fetch".into(),
            SelectorDefinition {
                members: vec!["DIRECT".into(), "working".into()],
                default: Some("DIRECT".into()),
            },
        )]))
        .unwrap();
    owner.activate(view).unwrap();
    owner.select("fetch", "working").unwrap();
    drop(owner);
    config.insert(
        0,
        serde_json::from_value(serde_json::json!({"cache_file_path": store})).unwrap(),
    );
}
async fn prepare(config: &[Config]) -> (ValidatedConfigs, crate::control::runtime::ControlService) {
    let mut validated = crate::config::compile_configs(config.to_vec())
        .await
        .unwrap();
    let control = crate::control::runtime::ControlService::new(validated.control.clone()).unwrap();
    control.runtime.prepare(&mut validated).await.unwrap();
    (validated, control)
}
async fn check_refresh(
    remote: &ResolvedRuleSource,
    config: &[Config],
    resources: &Arc<ResourceScope>,
    fixture: tokio::task::JoinHandle<()>,
) {
    let mut memory = cached_sources(std::slice::from_ref(remote));
    assert!(
        refresh_once(remote, config, &mut memory, None, resources)
            .await
            .unwrap()
    );
    fixture.await.unwrap();
    assert!(
        refresh_once(remote, config, &mut memory, None, resources)
            .await
            .is_err()
    );
}
async fn assert_no_direct(trap: &TcpListener, path: &Path) {
    assert!(
        timeout(Duration::from_millis(50), trap.accept())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), VALID);
}
pub(super) async fn background() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("cache.json");
    write_rule(&path, OLD);
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = automatic_config(&path, &trap, &proxy);
    let validated = crate::config::compile_configs(config.clone())
        .await
        .unwrap();
    check_group(&validated, &config, &resources, proxy).await;
    assert_no_direct(&trap, &path).await;
}
fn automatic_config(path: &Path, trap: &TcpListener, proxy: &TcpListener) -> Vec<Config> {
    let mut config = download_config(path, trap, "auto");
    config.insert(
        0,
        serde_json::from_value(serde_json::json!({
            "client_group": "auto", "type": "url-test", "lazy": true, "interval": 60,
            "url": "http://probe.invalid/", "client_proxies": [{
                "name": "working", "address": proxy.local_addr().unwrap().to_string(),
                "protocol": {"type": "socks"}
            }]
        }))
        .unwrap(),
    );
    config
}
async fn fail_second(proxy: TcpListener) {
    serve_first(&proxy).await;
    let (failed, _) = proxy.accept().await.unwrap();
    drop(failed);
}
async fn check_group(
    validated: &ValidatedConfigs,
    config: &[Config],
    resources: &Arc<ResourceScope>,
    proxy: TcpListener,
) {
    let automatic = &validated.catalog.as_ref().unwrap().selection.automatic;
    let group = &automatic.0["auto"];
    assert!(
        group
            .due_members(Instant::now() - Duration::from_secs(60))
            .is_some()
    );
    assert!(group.due_members(Instant::now()).is_none());
    let fixture = tokio::spawn(fail_second(proxy));
    check_attempts(validated, config, resources).await;
    timeout(Duration::from_secs(5), fixture)
        .await
        .unwrap()
        .unwrap();
    automatic.touch("auto", false);
    assert!(group.due_members(Instant::now()).is_some());
}
async fn check_attempts(
    validated: &ValidatedConfigs,
    config: &[Config],
    resources: &Arc<ResourceScope>,
) {
    let automatic = &validated.catalog.as_ref().unwrap().selection.automatic;
    let group = &automatic.0["auto"];
    let remote = &validated.remote_rules[0];
    let mut memory = cached_sources(std::slice::from_ref(remote));
    assert!(
        timed_refresh(remote, config, &mut memory, resources)
            .await
            .unwrap()
    );
    assert!(group.due_members(Instant::now()).is_none());
    assert!(
        timed_refresh(remote, config, &mut memory, resources)
            .await
            .is_err()
    );
    assert!(group.due_members(Instant::now()).is_none());
}
async fn timed_refresh(
    remote: &ResolvedRuleSource,
    config: &[Config],
    memory: &mut MemorySources,
    resources: &Arc<ResourceScope>,
) -> io::Result<bool> {
    timeout(
        Duration::from_secs(5),
        refresh_once(remote, config, memory, None, resources),
    )
    .await
    .unwrap()
}
