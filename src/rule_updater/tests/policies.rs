use super::*;
pub(super) fn conflicts() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, VALID);
    let first = source("https://example.com/a.json", &path);
    let second = source("https://example.com/b.json", &path);
    let mut conflicting = configs(&first);
    conflicting.extend(configs(&second).into_iter().skip(1));
    assert!(
        crate::config::create_server_configs(conflicting)
            .err()
            .unwrap()
            .to_string()
            .contains("conflicting remote")
    );
    missing_routes(first);
}
fn missing_routes(first: RuleSource) {
    let mut missing = first.clone();
    missing.download.as_mut().unwrap().client_chain =
        serde_json::from_value(serde_json::json!("missing")).unwrap();
    assert!(crate::config::create_server_configs(configs(&missing)).is_err());
    missing = first;
    missing.download.as_mut().unwrap().bootstrap_url = "missing".into();
    assert!(crate::config::create_server_configs(configs(&missing)).is_err());
}

pub(super) fn literals() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, VALID);
    let ranges = [
        "100.64.0.0/10".parse().unwrap(),
        "fd00::/64".parse().unwrap(),
    ];
    for scheme in ["udp", "tcp", "tls", "https", "h3"] {
        for host in ["100.64.0.2", "[::ffff:100.64.0.2]", "[fd00::2]"] {
            let mut source = source("https://remote.invalid/rules.json", &path);
            source.download.as_mut().unwrap().bootstrap_url = format!("{scheme}://{host}");
            reject_active(&source, scheme, host);
            reject_retained(&source, scheme, host, &ranges);
        }
    }
}
fn reject_active(source: &RuleSource, scheme: &str, host: &str) {
    let mut config = configs(source);
    config.push(
        serde_json::from_value(serde_json::json!({
            "dns_group": "fake", "dns_servers": "system",
            "fake_ip": {"ipv4_range": "100.64.0.0/10", "ipv6_range": "fd00::/64"}
        }))
        .unwrap(),
    );
    let error = crate::config::create_server_configs(config)
        .err()
        .expect("active synthetic bootstrap endpoint accepted");
    assert!(
        error
            .to_string()
            .contains("rule download/bootstrap endpoint"),
        "{scheme}://{host}: {error}"
    );
}
fn reject_retained(source: &RuleSource, scheme: &str, host: &str, ranges: &[ipnetwork::IpNetwork]) {
    let mut validated = crate::config::create_server_configs(configs(source)).unwrap();
    let error = validated.validate_network_endpoints(ranges).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("rule download/bootstrap endpoint"),
        "{scheme}://{host}: {error}"
    );
    validated
        .validate_network_endpoints(&["192.0.2.0/24".parse().unwrap()])
        .unwrap();
}
pub(super) async fn groups() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, VALID);
    for name in ["udp://100.64.0.2", "https://100.64.0.2"] {
        check_group(name, &path, &resources).await;
    }
}
async fn check_group(name: &str, path: &Path, resources: &Arc<ResourceScope>) {
    let mut source = source("https://remote.invalid/rules.json", path);
    source.download.as_mut().unwrap().bootstrap_url = name.into();
    let mut config = configs(&source);
    config.push(
        serde_json::from_value(serde_json::json!({
            "dns_group": name, "dns_servers": "udp://127.0.0.1:9",
            "fake_ip": {"ipv4_range": "100.64.0.0/10"}
        }))
        .unwrap(),
    );
    let mut validated = crate::config::create_server_configs(config.clone()).unwrap();
    validated
        .validate_network_endpoints(&["100.64.0.0/10".parse().unwrap()])
        .unwrap();
    let dns = crate::dns::build_dns_registry(validated.dns_groups, resources)
        .await
        .unwrap();
    dns.rule_bootstrap(name).await.unwrap();
}
pub(super) fn overrides() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, VALID);
    let remote = source("https://example.com/rules.json", &path);
    let config = override_config(dir.path(), &remote);
    let validated = crate::config::create_server_configs(config).unwrap();
    assert_eq!(validated.remote_rules.len(), 1);
    let mut count = 0;
    for rule in crate::config::resolved_visit::rules(&validated.configs) {
        assert!(matches!(
            rule.action,
            crate::config::ResolvedRuleActionConfig::Block
        ));
        assert!(rule.criteria.compiled.is_some());
        count += 1;
    }
    assert_eq!(count, 3);
}
fn override_config(dir: &Path, remote: &RuleSource) -> Vec<Config> {
    let mut flat = serde_json::to_value(remote).unwrap();
    flat["action"] = "block".into();
    serde_json::from_value(serde_json::json!([
        {"global_settings": {"rule_cache_dir": dir}},
        {"rule_source_group": "sources", "rules": [remote, {"domain": ["inline.example"]}]},
        {"rule_group": "policies", "rules": [flat]},
        {"address": "127.0.0.1:0", "rules": ["policies", {
            "masks": {"rule_source_group": "sources"}, "action": "block"
        }], "protocol": {"type": "websocket", "targets": [{
            "protocol": {"type": "socks"}, "override_rules": [flat]
        }]}}
    ]))
    .unwrap()
}
pub(super) fn empty() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, br#"{"version":1,"rules":[]}"#);
    let remote = source("https://example.com/rules.json", &path);
    let local = RuleSource::from_path(path);
    let mut compiler = crate::rules::Compiler::default();
    crate::rule_set::load_source(&local, &mut compiler).unwrap();
    assert!(
        crate::rule_set::load_source(&remote, &mut compiler)
            .err()
            .unwrap()
            .to_string()
            .contains("empty remote")
    );
}

pub(super) async fn redaction() {
    let dir = directory();
    let path = dir.path().join("cache.json");
    let source = source("http://127.0.0.1:1/rules?QUERY_SECRET", &path);
    write_rule(
        &path,
        br#"{"version":1,"rules":[{"DOWNLOADED_SECRET":true}]}"#,
    );
    assert_redacted(&source, &path).await;
    write_rule(
        &path,
        br#"{"version":1,"rules":[{"domain_regex":["DOWNLOADED_SECRET"]}]}"#,
    );
    let alias = dir.path().join("alias.json");
    symlink(&path, &alias).unwrap();
    assert_alias(&source, &alias).await;
}
async fn assert_redacted(source: &RuleSource, path: &Path) {
    let error = crate::config::compile_configs(configs(source))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("remote rule data failed validation"),
        "{error}"
    );
    assert!(error.contains(path.to_str().unwrap()), "{error}");
    assert!(!error.contains("DOWNLOADED_SECRET"), "{error}");
    assert!(!error.contains("QUERY_SECRET"), "{error}");
}
fn alias_group(alias: &Path) -> Config {
    serde_json::from_value(serde_json::json!({
        "rule_source_group": "alias", "rules": [{
            "path": alias, "format": "mihomo_text", "behavior": "ipcidr"
        }]
    }))
    .unwrap()
}
async fn assert_alias(source: &RuleSource, alias: &Path) {
    let mut config = configs(source);
    config.insert(0, alias_group(alias));
    let error = crate::config::compile_configs(config)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("local rule source overlaps rule_cache_dir"),
        "{error}"
    );
    assert!(!error.contains("DOWNLOADED_SECRET"), "{error}");
}
