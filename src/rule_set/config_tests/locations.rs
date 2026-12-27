use super::*;
pub(super) fn all() {
    for field in ["masks", "conditions"] {
        check_rule_locations(field);
    }
}

fn check_rule_locations(field: &str) {
    let dir = tempfile::tempdir().unwrap();
    let mut configs = location_configs(field);
    configs = serde_json::from_str(&serde_json::to_string(&configs).unwrap()).unwrap();
    let expected = location_files(dir.path());
    anchor(&mut configs, &dir.path().join("config.json")).unwrap();
    assert_eq!(dependencies(&mut configs).unwrap(), expected);
    for path in &expected {
        write_domains(path, "example.com");
    }
    let mut compiler = Compiler::default();
    load(&mut configs, &mut compiler).unwrap();
    rule_visit::compile(&mut configs, &mut compiler).unwrap();
    assert_eq!(compiler.sources.len(), expected.len());
    check_matches(&mut configs);
}
fn check_matches(configs: &mut [Config]) {
    let mut count = 0;
    rule_visit::visit(
        configs,
        &mut |rule: &mut RuleConfig| {
            assert_eq!(
                rule.criteria
                    .compiled
                    .as_ref()
                    .unwrap()
                    .evaluate(Some("example.com"), None, 443),
                Outcome::Match
            );
            count += 1;
            Ok(())
        },
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(count, 11);
}
fn location_files(dir: &Path) -> Vec<PathBuf> {
    let names = [
        "default",
        "group",
        "policy",
        "reality",
        "server",
        "shadow",
        "tls",
        "tun",
        "websocket",
    ];
    names
        .iter()
        .map(|name| dir.join(format!("{name}.json")))
        .collect()
}
fn location_configs(field: &str) -> Vec<Config> {
    let rule = |name: &str| location_rule(field, name);
    let websocket = json!({"type": "websocket", "targets": [{
        "protocol": {"type": "socks"}, "override_rules": [rule("websocket")]
    }]});
    let tls = |name: &str| tls_config(&websocket, rule(name));
    location_servers(rule, tls, &websocket)
}
fn location_rule(field: &str, name: &str) -> Value {
    json!({field: {"all": [
        {"path": format!("{name}.json")}, {"not": {"domain": ["excluded.example"]}}
    ]}})
}
fn tls_config(websocket: &Value, rule: Value) -> Value {
    json!({
        "cert": "unused", "key": "unused", "protocol": websocket,
        "override_rules": [rule]
    })
}
fn location_servers(
    rule: impl Fn(&str) -> Value,
    tls: impl Fn(&str) -> Value,
    websocket: &Value,
) -> Vec<Config> {
    serde_json::from_value(json!([
        {"rule_source_group": "files", "rules": ["group.json"]},
        {"rule_group": "policies", "rules": [rule("policy")]},
        {"device_name": "tun-test", "address": "10.0.0.1", "netmask": "255.255.255.0", "rules": [rule("tun")]},
        {"address": "127.0.0.1:1080", "rules": [rule("server")], "protocol": {
            "type": "tls", "tls_targets": {"front.test": tls("tls")},
            "default_tls_target": tls("default"),
            "shadowtls_targets": {"front.test": {
                "password": "unused", "handshake": {"address": "example.com:443"},
                "protocol": websocket, "override_rules": [rule("shadow")]
            }},
            "reality_targets": {"front.test": {
                "private_key": "unused", "dest": "example.com:443", "override_rules": [rule("reality")],
                "protocol": {"type": "xhttp", "http_version": "h1", "protocol": websocket}
            }}
        }}
    ])).unwrap()
}
pub(super) fn string() {
    let configs =
        serde_json::from_value(json!([server(json!([{"masks": {"path": "a.json"}}]))])).unwrap();
    let error = create_server_configs(configs).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("must be absolute for string configs")
    );
}

pub(super) async fn files() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    for (index, dir, name) in [(0, &first, "first.example"), (1, &second, "second.example")] {
        files.push(write_config(index, dir.path(), name));
    }
    let configs = crate::config::load_configs(&files).await.unwrap();
    let validated = create_server_configs(configs).unwrap();
    check_files(&validated);
}
fn check_files(validated: &crate::config::ValidatedConfigs) {
    for (index, name) in ["first.example", "second.example"].into_iter().enumerate() {
        let crate::config::ResolvedConfig::Server(server) = &validated.configs[index] else {
            panic!("expected server")
        };
        let rule = server.rules.iter().next().unwrap();
        assert_eq!(
            rule.criteria
                .compiled
                .as_ref()
                .unwrap()
                .evaluate(Some(name), None, 443),
            Outcome::Match
        );
    }
    assert_eq!(validated.reload_files.len(), 2);
}
fn write_config(index: u16, dir: &Path, name: &str) -> String {
    write_domains(&dir.join("list.json"), name);
    let mut config = file_config(index);
    if index == 0 {
        config["rule_sets"] = json!({"files": {"type": "sources", "rules": ["list.json"]}});
    }
    let path = dir.join("config.json");
    std::fs::write(&path, config.to_string()).unwrap();
    path.to_str().unwrap().to_owned()
}
fn file_config(index: u16) -> Value {
    let predicate = if index == 0 {
        json!({"rule_source_group":"files"})
    } else {
        json!({"path":"list.json"})
    };
    let inbound = format!("inbound-{index}");
    let policy = format!("policy-{index}");
    json!({
        "version": 1,
        "inbounds": {(inbound): {
            "listen": format!("127.0.0.1:{}", 1080 + index),
            "protocol": {"type": "socks"},
            "routing": policy
        }},
        "routing": {(policy): {
            "rules": [{"match": predicate, "action": {"type": "route", "target": "direct"}}],
            "default": {"type": "reject"}
        }}
    })
}
