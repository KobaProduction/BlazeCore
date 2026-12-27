use super::*;
use crate::control::selection::SelectorDefinition;

#[tokio::test]
async fn readiness_follows_activation_publication_rollback_and_shutdown() {
    let mut service = ControlService::new(ControlConfig::default()).unwrap();
    let runtime = service.runtime.clone();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let initial = generation(1, &resources);
    let candidate = generation(2, &resources);
    activate_initial(&runtime, &initial).await;
    rollback(&runtime, initial, &candidate).await;
    switch_candidate(&runtime, candidate).await;
    runtime.withdraw_readiness();
    assert_eq!(runtime.readiness(), (Some(2), false));
    service.shutdown().await;
    assert!(runtime.commit_readiness(2, || ()).is_err());
    assert_eq!(runtime.readiness(), (Some(2), false));
}
async fn activate_initial(runtime: &ControlRuntime, initial: &Arc<Generation>) {
    assert_eq!(runtime.readiness(), (None, false));
    runtime.begin_activation(initial).await.unwrap();
    runtime.publish(initial.clone()).await.unwrap();
    assert!(
        runtime
            .commit_readiness(1, || panic!("unready generation published"))
            .is_err()
    );
    runtime.resume().await.unwrap();
    assert!(runtime.with_probe_generation(1, || ()).is_ok());
    assert_eq!(runtime.readiness(), (Some(1), false));
    runtime.commit_readiness(1, || ()).unwrap();
    assert_eq!(runtime.readiness(), (Some(1), true));
}
async fn rollback(runtime: &ControlRuntime, initial: Arc<Generation>, candidate: &Arc<Generation>) {
    runtime.begin_activation(candidate).await.unwrap();
    assert_eq!(runtime.readiness(), (Some(1), false));
    runtime.publish(initial).await.unwrap();
    assert_eq!(runtime.readiness(), (Some(1), false));
    runtime.resume().await.unwrap();
    assert_eq!(runtime.readiness(), (Some(1), false));
    runtime.commit_readiness(1, || ()).unwrap();
    assert_eq!(runtime.readiness(), (Some(1), true));
}
async fn switch_candidate(runtime: &ControlRuntime, candidate: Arc<Generation>) {
    runtime.begin_activation(&candidate).await.unwrap();
    runtime.publish(candidate).await.unwrap();
    assert_eq!(runtime.readiness(), (Some(2), false));
    runtime.resume().await.unwrap();
    assert!(runtime.commit_readiness(1, || ()).is_err());
    assert_eq!(runtime.readiness(), (Some(2), false));
    runtime.commit_readiness(2, || ()).unwrap();
    assert_eq!(runtime.readiness(), (Some(2), true));
}
fn notes_config() -> ControlConfig {
    ControlConfig {
        listeners: vec![
            serde_json::from_str(
                r#"{"clash_api_address":"127.0.0.1:0","secret":"test","connection_notes":true}"#,
            )
            .unwrap(),
        ],
        ..Default::default()
    }
}
#[tokio::test]
async fn connection_notes_budget_survives_reload_without_retaining_generation() {
    use crate::control::connection_notes::MAX_FLOWS;
    let mut service = ControlService::new(notes_config()).unwrap();
    let registry = service.runtime.flows.clone();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let old = generation(1, &resources);
    let weak = Arc::downgrade(&old);
    service.runtime.publish(old).await.unwrap();
    let buffers: Vec<_> = (0..MAX_FLOWS)
        .map(|_| registry.start_notes().unwrap())
        .collect();
    let next = generation(2, &resources);
    service.runtime.publish(next).await.unwrap();
    assert!(weak.upgrade().is_none());
    assert!(Arc::ptr_eq(&registry, &service.runtime.flows));
    assert!(registry.start_notes().is_none());
    drop(buffers);
    assert!(registry.start_notes().is_some());
    assert_restart(&service).await;
    service.shutdown().await;
}
async fn assert_restart(service: &ControlService) {
    let mut changed = crate::config::create_server_configs(
        serde_json::from_str(r#"[{"clash_api_address":"127.0.0.1:0","secret":"test"}]"#).unwrap(),
    )
    .unwrap();
    assert!(
        service.runtime.prepare(&mut changed).await.is_err(),
        "changing opt-in requires restart"
    );
}
fn selection() -> Arc<SelectionView> {
    SelectionOwner::new(None)
        .unwrap()
        .prepare(std::collections::BTreeMap::from([(
            "outbound".into(),
            SelectorDefinition {
                members: vec!["east".into(), "west".into()],
                default: Some("east".into()),
            },
        )]))
        .unwrap()
}
fn generation(id: u64, resources: &Arc<crate::resources::ResourceScope>) -> Arc<Generation> {
    let selection = selection();
    Arc::new(Generation {
        id,
        managed_inbounds: None,
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        wireguard_servers: Default::default(),
        catalog: Catalog {
            nodes: Default::default(),
            selection,
        },
        rules: Vec::new(),
        probes: crate::clash_api::probes::ProbeState::new(
            Arc::new(crate::resolver::NativeResolver::new()),
            Vec::new(),
            resources,
        ),
        leaf_udp_support: Default::default(),
    })
}

#[tokio::test]
async fn preparation_only_attaches_flow_tracking_when_a_listener_is_configured() {
    for mode in ["selector", "cache", "listener"] {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("cache.db");
        let mut validated = tracking_config(mode, &cache);
        assert!(validated.catalog.is_some(), "{mode}");
        let mut service = ControlService::new(validated.control.clone()).unwrap();
        let (id, rules) = service.runtime.prepare(&mut validated).await.unwrap();
        assert_eq!(rules.len(), 1, "{mode}");
        assert_eq!(rules[0]["proxy"], "outbound", "{mode}");
        check_context(&validated, mode, id, &service);
        service.shutdown().await;
    }
}
fn tracking_config(mode: &str, cache: &std::path::Path) -> ValidatedConfigs {
    let mut configs = proxy_config(mode);
    if mode == "cache" {
        configs
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"cache_file_path":cache}));
    } else if mode == "listener" {
        configs
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"clash_api_address":"127.0.0.1:0", "secret":"test"}));
    }
    crate::config::create_server_configs(serde_json::from_value(configs).unwrap()).unwrap()
}
fn proxy_config(mode: &str) -> serde_json::Value {
    serde_json::json!([
        {"client_group":"outbound", "type":if mode == "selector" { "selector" } else { "round-robin" }, "client_chains":[
            {"name":"proxy", "address":"proxy.invalid:8080", "protocol":{"type":"http"}}
        ]},
        {"name":"entry", "address":"127.0.0.1:0", "protocol":{"type":"socks"}, "rules":[
            {"mask":"0.0.0.0/0", "action":"allow", "client_chain":"outbound"}
        ]}
    ])
}
fn check_context(validated: &ValidatedConfigs, mode: &str, id: u64, service: &ControlService) {
    let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!("{mode}")
    };
    let rule = server.rules.iter().next().unwrap();
    let description = rule.criteria.description.as_ref().unwrap();
    assert_eq!(description.proxy, "outbound", "{mode}");
    if mode == "listener" {
        let context = description.context.as_ref().unwrap();
        assert_eq!(context.generation, id);
        assert_eq!(context.inbound, "entry");
        assert_eq!(context.scope, "root");
        assert_eq!(context.protocol, "Socks5");
        assert!(Arc::ptr_eq(&context.registry, &service.runtime.flows));
    } else {
        assert!(description.context.is_none(), "{mode}");
    }
}
#[tokio::test]
async fn activation_reconciles_latest_selection_and_saturation_cannot_block_publication() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut service = ControlService::new(ControlConfig::default()).unwrap();
        let runtime = service.runtime.clone();
        let candidate = prepare_candidate(&runtime).await;
        let mut requests = saturate(&runtime).await;
        assert_busy(&runtime).await;
        runtime.publish(candidate.clone()).await.unwrap();
        runtime.resume().await.unwrap();
        while let Some(result) = requests.join_next().await {
            assert!(result.unwrap().is_ok());
        }
        assert_eq!(candidate.catalog.selection.snapshot()["outbound"], "east");
        assert_eq!(runtime.selections.available_permits(), 64);
        service.shutdown().await;
    })
    .await
    .unwrap();
}
async fn prepare_candidate(runtime: &ControlRuntime) -> Arc<Generation> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let first = generation(1, &resources);
    runtime.publish(first).await.unwrap();
    runtime.resume().await.unwrap();
    let candidate = generation(2, &resources);
    runtime
        .request(|reply| Command::Prepare(candidate.catalog.selection.clone(), reply))
        .await
        .unwrap();
    runtime
        .select(1, "outbound".into(), "west".into())
        .await
        .unwrap();
    runtime.begin_activation(&candidate).await.unwrap();
    assert_eq!(candidate.catalog.selection.snapshot()["outbound"], "west");
    candidate
}
async fn saturate(runtime: &Arc<ControlRuntime>) -> tokio::task::JoinSet<io::Result<()>> {
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let runtime = runtime.clone();
        requests.spawn(async move { runtime.select(1, "outbound".into(), "east".into()).await });
    }
    while runtime.selections.available_permits() != 0 {
        tokio::task::yield_now().await;
    }
    requests
}
async fn assert_busy(runtime: &ControlRuntime) {
    assert_eq!(
        runtime
            .select(1, "outbound".into(), "east".into())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}
#[tokio::test]
async fn shutdown_completes_owned_saves_and_releases_cache_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache.db");
    let mut service = cache_service(&path);
    let resources = crate::resources::test_support::new_scope(Default::default());
    service
        .runtime
        .publish(generation(1, &resources))
        .await
        .unwrap();
    service.runtime.resume().await.unwrap();
    service
        .runtime
        .select(1, "outbound".into(), "west".into())
        .await
        .unwrap();
    assert!(super::super::store::SelectionStore::open(&path).is_err());
    service.shutdown().await;
    let (_, restored) = super::super::store::SelectionStore::open(&path).unwrap();
    assert_eq!(restored["outbound"], "west");
}
fn cache_service(path: &std::path::Path) -> ControlService {
    ControlService::new(ControlConfig {
        cache_file_path: Some(path.to_owned()),
        ..Default::default()
    })
    .unwrap()
}
