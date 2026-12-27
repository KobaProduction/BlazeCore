use super::*;
use crate::rule_set::source_identity;
pub(super) fn identity() {
    let dir = directory();
    let parent = dir.path().join("parent");
    std::fs::create_dir(&parent).unwrap();
    let alias = dir.path().join("alias");
    symlink(&parent, &alias).unwrap();
    let canonical_parent = parent.canonicalize().unwrap();

    write_rule(&parent.join("existing.json"), VALID);
    for name in ["existing.json", "missing.json"] {
        assert_eq!(
            source_identity(&alias.join(name)).unwrap(),
            canonical_parent.join(name)
        );
    }
    assert_parents(&parent, &alias, &canonical_parent);
}
fn assert_parents(parent: &Path, alias: &Path, canonical_parent: &Path) {
    let missing_parent = alias.join("missing/rules.json");
    assert_eq!(
        source_identity(&missing_parent).unwrap(),
        canonical_parent.join("missing/rules.json")
    );
    assert_eq!(
        source_identity(&parent.join("../parent/existing.json")).unwrap(),
        canonical_parent.join("existing.json")
    );
}

pub(super) async fn traversal() {
    let dir = directory();
    let cache = dir.path().join("cache");
    std::fs::create_dir(&cache).unwrap();
    let missing = dir.path().join("missing");
    let alias = missing.join("../cache");
    let path = dir.path().join("config.json");
    for extra in [
        serde_json::json!({"certificate_source": "acme", "type": "acme", "domains": ["example.com"],
            "directory_url": "https://ca.invalid/directory", "state_dir": alias.join("acme"),
            "challenge": {"type": "tls_alpn01"}}),
        serde_json::json!({"cache_file_path": alias.join("state")}),
        serde_json::json!({"dns_group": "dns", "dns_servers": "system", "fake_ip": {"state_file": alias.join("fake")}}),
        serde_json::json!({"path": alias.join("socket"), "protocol": {"type": "socks"}}),
    ] {
        check_traversal(&path, &cache, &missing, extra).await;
    }
}
async fn check_traversal(path: &Path, cache: &Path, missing: &Path, extra: serde_json::Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&serde_json::json!([
            {"global_settings": {"rule_cache_dir": cache}}, extra
        ]))
        .unwrap(),
    )
    .unwrap();
    let error = crate::config::load_configs(&[path.to_string_lossy().into_owned()])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unresolved parent"), "{error}");
    assert!(!missing.exists());
    assert_eq!(std::fs::read_dir(cache).unwrap().count(), 0);
}
#[cfg(target_os = "linux")]
pub(super) fn managed() {
    let dir = directory();
    let root = Path::new("/run/blazecore");
    let alias = dir.path().join("managed-state");
    symlink(root, &alias).unwrap();
    let namespace = std::fs::metadata("/proc/self/ns/net").unwrap();
    for extension in ["lock", "json", "pending"] {
        let name = format!("netns-{}-{}.{extension}", namespace.dev(), namespace.ino());
        check_managed(root, &alias, &name);
    }
    let mut empty = vec![cache_config(root.into())];
    assert!(crate::rule_set::validate_remote_paths(&mut empty, &[]).is_err());
    let mut separate = vec![cache_config(root.join("rule-cache"))];
    crate::rule_set::validate_remote_paths(&mut separate, &[]).unwrap();
}
#[cfg(target_os = "linux")]
fn check_managed(root: &Path, alias: &Path, name: &str) {
    let path = root.join(name);
    let before = std::fs::symlink_metadata(&path).ok().map(|m| stamp(&m));
    let contents = std::fs::read(&path).ok();
    for directory in [root, alias] {
        let remote = source("https://example.invalid/rules.json", &directory.join(name));
        let error = crate::rule_set::validate_remote_paths(&mut configs(&remote), &[]).unwrap_err();
        assert!(error.to_string().contains("managed TUN state"), "{error}");
    }
    assert_eq!(
        std::fs::symlink_metadata(&path).ok().map(|m| stamp(&m)),
        before
    );
    assert_eq!(std::fs::read(&path).ok(), contents);
}
pub(super) fn reserved() {
    let dir = directory();
    let cache = dir.path().join("cache");
    std::fs::create_dir(&cache).unwrap();
    check_reserved(&cache);
    check_alias(dir.path(), &cache);
    check_outside(dir.path(), &cache);
}
fn check_reserved(cache: &Path) {
    for extra in [
        serde_json::json!({"cache_file_path": cache.join("state")}),
        serde_json::json!({"dns_group": "dns", "dns_servers": "system", "fake_ip": {"state_file": cache.join("fake")}}),
        serde_json::json!({"pem": "key", "path": cache.join("key.pem")}),
        serde_json::json!({"path": cache.join("socket"), "protocol": {"type": "socks"}}),
        serde_json::json!({"rule_source_group": "local", "rules": [{"path": cache.join("missing.json")}]}),
    ] {
        let mut configs: Vec<Config> = serde_json::from_value(serde_json::json!([
            {"global_settings": {"rule_cache_dir": cache}}, extra
        ]))
        .unwrap();
        let error = crate::rule_set::validate_remote_paths(&mut configs, &[]).unwrap_err();
        assert!(error.to_string().contains("overlap"), "{error}");
    }
}
fn check_alias(dir: &Path, cache: &Path) {
    let mut configs = vec![cache_config(cache.to_owned())];
    assert!(
        crate::rule_set::validate_remote_paths(&mut configs, &[cache.join("config.json")]).is_err()
    );
    let alias = cache.join("outside.json");
    symlink(dir.join("outside.json"), &alias).unwrap();
    configs.push(
        serde_json::from_value(serde_json::json!({
            "rule_source_group": "alias", "rules": [{"path": alias}]
        }))
        .unwrap(),
    );
    assert!(crate::rule_set::validate_remote_paths(&mut configs, &[]).is_err());
}
fn check_outside(dir: &Path, cache: &Path) {
    let outside_alias = dir.join("alias");
    symlink(cache, &outside_alias).unwrap();
    let mut configs: Vec<Config> = serde_json::from_value(serde_json::json!([
        {"global_settings": {"rule_cache_dir": cache}},
        {"cache_file_path": outside_alias.join("not-created/state")}
    ]))
    .unwrap();
    assert!(crate::rule_set::validate_remote_paths(&mut configs, &[]).is_err());
}
pub(super) fn declarations() {
    let dir = directory();
    let root = dir.path().join("cache");
    check_children(&root);
    check_root(root);
}
fn check_children(root: &Path) {
    for name in [
        "../outside.json",
        "nested/rules.json",
        "owner.lock",
        "OWNER.LOCK",
        "Owner.Lock",
        "rules.json.blazecore-update.lock",
        "rules.json.BLAZECORE-UPDATE.LOCK",
        "rules.json.blazecore-update.tmp",
        "rules.json.BlazeCore-Update.Tmp",
    ] {
        let remote = source("https://example.com/rules.json", &root.join(name));
        let mut config = configs(&remote);
        config[0] = cache_config(root.to_owned());
        assert!(
            crate::rule_set::validate_remote_paths(&mut config, &[]).is_err(),
            "{name}"
        );
    }
}
fn check_root(root: PathBuf) {
    let remote = source("https://example.com/rules.json", &root.join("rules.json"));
    let mut config = configs(&remote);
    crate::rule_set::validate_remote_paths(&mut config, &[]).unwrap();
    let mut duplicate = config.clone();
    duplicate.push(cache_config(root));
    assert!(crate::rule_set::validate_remote_paths(&mut duplicate, &[]).is_err());
    config.remove(0);
    assert!(
        crate::rule_set::validate_remote_paths(&mut config, &[])
            .unwrap_err()
            .to_string()
            .contains("omit path")
    );
    crate::rule_set::visit_sources(&mut config, &mut |source| {
        source.path.clear();
        Ok(())
    })
    .unwrap();
    crate::rule_set::validate_remote_paths(&mut config, &[]).unwrap();
}

pub(super) fn acme() {
    let dir = directory();
    let root = dir.path().join("cache");
    for state in [dir.path().to_path_buf(), root.clone(), root.join("acme")] {
        let mut configs: Vec<Config> = serde_json::from_value(serde_json::json!([
            {"global_settings": {"rule_cache_dir": root}},
            {"certificate_source": "acme", "type": "acme", "domains": ["example.com"],
             "directory_url": "https://ca.invalid/directory", "state_dir": state,
             "challenge": {"type": "tls_alpn01"}}
        ]))
        .unwrap();
        let error = crate::rule_set::validate_remote_paths(&mut configs, &[]).unwrap_err();
        assert!(
            error.to_string().contains("ACME state directory"),
            "{error}"
        );
    }
}

pub(super) async fn normalized() {
    let dir = directory();
    let path = dir.path().join("cache.txt");
    write_rule(&path, VALID);
    let mut remote = source("https://example.com/rules.json?SECRET", &path);
    remote.format = None;
    let mut normalized = configs(&remote);
    let deliveries =
        crate::rule_set::normalize_sources(&mut normalized, &mut crate::rules::Compiler::default())
            .unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_stripped(&mut normalized);
    let validated = crate::config::compile_configs(configs(&remote))
        .await
        .unwrap();
    assert_eq!(validated.remote_rules.len(), 1);
    assert_eq!(predicates(&validated).len(), 1);
    assert!(validated.reload_files.is_empty());
}
fn assert_stripped(normalized: &mut [Config]) {
    let mut count = 0;
    crate::rule_set::visit_sources(normalized, &mut |source| {
        assert!(source.url.is_none());
        assert!(source.download.is_none());
        assert!(source.update_interval.is_none());
        count += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);
}
pub(super) fn guards() {
    let resources = new_scope(GlobalLimits::default());
    let configs: Vec<Config> = serde_json::from_value(serde_json::json!([
        {"dns_group": "unavailable", "dns_servers": "system", "fake_ip": {"state_file": "/unavailable/state"}},
        {"address": "10.12.0.1", "netmask": "255.255.255.0", "device_name": "tun0", "rules": "allow-all-direct"}
    ])).unwrap();
    let dns = DnsRegistry::for_rule_bootstrap(
        &configs,
        &["203.0.113.0/24".parse().unwrap()],
        GlobalLimits::default(),
        &resources,
    )
    .unwrap();
    check_ranges(&dns);
}
fn check_ranges(dns: &DnsRegistry) {
    assert!(
        dns.forbidden_ranges()
            .iter()
            .any(|range| range.contains("198.18.0.53".parse::<std::net::IpAddr>().unwrap()))
    );
    assert!(dns.get_by_name("unavailable").is_none());
    assert!(
        dns.forbidden_ranges()
            .iter()
            .any(|range| range.contains("203.0.113.1".parse().unwrap()))
    );
}

pub(super) async fn protection() {
    let dir = directory();
    let path = dir.path().join("cache.json");
    write_rule(&path, VALID);
    let source = source("https://example.com/rules.json", &path);
    check_sources(&source, &path).await;
    check_pem(&source, &path).await;
    check_declaring(&source, &path).await;
}
async fn check_sources(source: &RuleSource, path: &Path) {
    for extra in [
        serde_json::json!({"cache_file_path": path}),
        serde_json::json!({"dns_group": "dns", "dns_servers": "system", "fake_ip": {"state_file": path}}),
        serde_json::json!({"path": path, "protocol": {"type": "socks"}}),
        serde_json::json!({"rule_source_group": "other", "rules": [{"path": stage_path(path)}]}),
    ] {
        let mut config = configs(source);
        config.push(serde_json::from_value(extra).unwrap());
        assert!(
            crate::config::compile_configs(config)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("overlap")
        );
        assert_eq!(std::fs::read(path).unwrap(), VALID);
    }
}
async fn check_pem(source: &RuleSource, path: &Path) {
    let mut config = configs(source);
    config.push(serde_json::from_value(serde_json::json!({"pem": "pem", "path": path})).unwrap());
    assert!(
        crate::config::convert_cert_paths(config)
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("overlap")
    );
}
async fn check_declaring(source: &RuleSource, path: &Path) {
    // Declaring-file protection runs before any rule decoding or networking.
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&configs(source)).unwrap(),
    )
    .unwrap();
    assert!(
        crate::config::load_configs(&[path.to_str().unwrap().into()])
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("overlap")
    );
}
