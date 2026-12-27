use super::*;
pub(super) fn inline() {
    let dir = directory();
    let remote = source(
        "https://example.com/rules.json",
        &dir.path().join("cache.json"),
    );
    let proxy = serde_json::json!({"address": "127.0.0.1:1080", "protocol": {"type": "socks"}});
    for chain in [
        serde_json::json!("direct"),
        proxy.clone(),
        serde_json::json!([{"pool": ["direct", proxy.clone()]}]),
    ] {
        assert_dns(&remote, &chain);
    }
    assert_rejected_chains(&remote, proxy);
    assert_bad_dns(&remote);
    assert_precedence(remote);
}
fn assert_dns(remote: &RuleSource, chain: &serde_json::Value) {
    for dns in [
        "system",
        "udp://127.0.0.1",
        "tcp://127.0.0.1",
        "tls://127.0.0.1",
        "https://127.0.0.1/dns-query",
    ] {
        let mut source = remote.clone();
        source.download.as_mut().unwrap().client_chain =
            serde_json::from_value(chain.clone()).unwrap();
        source.download.as_mut().unwrap().bootstrap_url = dns.into();
        crate::config::validate_rule_bootstrap(&configs(&source), vec![source]).unwrap();
    }
}
fn assert_rejected_chains(remote: &RuleSource, proxy: serde_json::Value) {
    for chain in [
        serde_json::json!("named"),
        serde_json::json!([{"pool": [proxy.clone(), "named"]}]),
        serde_json::json!({"address": "127.0.0.1:443", "transport": "quic", "protocol": {"type": "socks"}}),
        serde_json::json!([proxy, "direct"]),
    ] {
        let mut source = remote.clone();
        source.download.as_mut().unwrap().client_chain = serde_json::from_value(chain).unwrap();
        assert!(crate::config::validate_rule_bootstrap(&configs(&source), vec![source]).is_err());
    }
}
fn assert_bad_dns(remote: &RuleSource) {
    for dns in ["h3://127.0.0.1", "udp://dns.invalid", "named"] {
        let mut source = remote.clone();
        source.download.as_mut().unwrap().bootstrap_url = dns.into();
        assert!(crate::config::validate_rule_bootstrap(&configs(&source), vec![source]).is_err());
    }
}
fn assert_precedence(remote: RuleSource) {
    let mut config = configs(&remote);
    config.push(
        serde_json::from_value(
            serde_json::json!({"dns_group": "system", "dns_servers": "tcp://127.0.0.1"}),
        )
        .unwrap(),
    );
    let error = crate::config::validate_rule_bootstrap(&config, vec![remote]).unwrap_err();
    assert!(error.to_string().contains("named DNS"), "{error}");
}

pub(super) async fn refetch() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("cache.json");
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let remote = source(&url, &path);
    let config = bootstrap(configs(&remote), &[], &resources).await.unwrap();
    fixture.await.unwrap();
    crate::config::compile_configs(config).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), VALID);

    let unsupported = reject_invalid(&path, remote, &resources).await;
    repair(&path, &resources).await;
    reject_multiple(&path, unsupported, &resources).await;
}
async fn reject_invalid(
    path: &Path,
    remote: RuleSource,
    resources: &Arc<ResourceScope>,
) -> RuleSource {
    write_rule(path, b"DOWNLOADED_SECRET invalid");
    let mut unsupported = remote.clone();
    unsupported.download.as_mut().unwrap().bootstrap_url = "named".into();
    let error = bootstrap(configs(&unsupported), &[], resources)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid rule bootstrap_url"), "{error}");
    assert!(!error.contains("DOWNLOADED_SECRET"), "{error}");
    assert_eq!(std::fs::read(path).unwrap(), b"DOWNLOADED_SECRET invalid");
    unsupported
}
async fn repair(path: &Path, resources: &Arc<ResourceScope>) {
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let repaired = source(&url, path);
    let (_, memory) =
        super::super::bootstrap(configs(&repaired), &[], Default::default(), None, resources)
            .await
            .unwrap();
    fixture.await.unwrap();
    assert_eq!(memory[path].digest, blake3::hash(VALID));
    assert_eq!(std::fs::read(path).unwrap(), VALID);
}
async fn reject_multiple(path: &Path, mut unsupported: RuleSource, resources: &Arc<ResourceScope>) {
    std::fs::remove_file(path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = source(
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        path,
    );
    unsupported.url = remote.url.clone();
    unsupported.path = path.parent().unwrap().join("second.json");
    let mut config = configs(&remote);
    config.extend(configs(&unsupported).into_iter().skip(1));
    assert_bad_route(config, resources).await;
    assert!(!path.exists());

    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
async fn assert_bad_route(config: Vec<Config>, resources: &Arc<ResourceScope>) {
    assert!(
        bootstrap(config, &[], resources)
            .await
            .unwrap_err()
            .to_string()
            .contains("invalid rule bootstrap_url")
    );
}
