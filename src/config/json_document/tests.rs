use serde_json::json;

fn socks_preset() -> serde_json::Value {
    json!({
        "params": {"username": {"type": "string"}},
        "body": {"type": "socks", "username": {"$param": "username"}, "password": "fixture"}
    })
}

fn canonical_document() -> serde_json::Value {
    json!({
        "version": 1,
        "inbounds": {
            "local": {"listen": "127.0.0.1:1080", "protocol": {"type": "mixed"}, "routing": "main"}
        },
        "outbounds": {
            "proxy": {
                "server": "127.0.0.1:1081",
                "protocol": {"$use": "socks", "args": {"username": "fixture"}}
            }
        },
        "routing": {
            "main": {
                "rules": [{"match": {"domain_suffix": ["example.org"]}, "action": {"type": "route", "target": "proxy"}}],
                "default": {"type": "reject"}
            }
        },
        "presets": {"socks": socks_preset()}
    })
}

#[test]
fn canonical_document_lowers_expanded_outbound_and_explicit_default() {
    let document = canonical_document();
    let result = crate::config::load_config_str(&document.to_string()).unwrap();
    let serialized = serde_json::to_value(&result).unwrap();
    let actual = serialized.as_array().unwrap();
    assert!(actual.iter().any(|entry| entry["name"] == "local"));
    assert!(
        actual.iter().any(|entry| {
            entry["rule_group"] == "main" && entry["rules"][1]["action"] == "block"
        })
    );
    assert!(actual.iter().any(|entry| {
        entry["client_group"] == "proxy" && entry.to_string().contains(r#""username":"fixture""#)
    }));
}

const CERTIFICATES: &str = r#"{
        "version":1,
        "certificates":{
            "preset":{"type":"pem","path":{"$use":"stored"}},
            "caller":{"type":"pem","path":{"$use":"copy","args":{"path":"supplied.pem"}}}
        }
    }"#;
const PRESETS: &str = r#"{
        "version":1,
        "presets":{
            "stored":{"body":"stored.pem"},
            "copy":{"params":{"path":{"type":"string"}},"body":{"$use":"pass","args":{"source":{"$param":"path"}}}},
            "pass":{"params":{"source":{"type":"string"}},"body":{"$param":"source"}}
        }
    }"#;

#[test]
fn merged_presets_keep_definition_and_argument_file_origins() {
    let temp = tempfile::tempdir().unwrap();
    let receiver = temp.path().join("receiver/config.json");
    let presets = temp.path().join("library/presets.json");
    let mut batch = super::Batch::default();
    batch.add(CERTIFICATES, Some(&receiver)).unwrap();
    batch.add(PRESETS, Some(&presets)).unwrap();
    let configs = batch.compile().unwrap();
    let paths = configs
        .iter()
        .map(pem_path)
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(paths["caller"], temp.path().join("receiver/supplied.pem"));
    assert_eq!(paths["preset"], temp.path().join("library/stored.pem"));
}

fn pem_path(config: &super::Config) -> (&str, &std::path::Path) {
    let super::Config::NamedPem(pem) = config else {
        panic!("expected named PEM");
    };
    let crate::config::PemSource::Path(path) = &pem.source else {
        panic!("expected PEM path");
    };
    (pem.pem.as_str(), std::path::Path::new(path))
}

#[test]
fn unresolved_policy_in_unused_inbound_or_outbound_is_rejected() {
    let result = super::parse(
        r#"{
        "version": 1,
        "routing": {"main": {"default": {"type": "route", "target": "missing"}}}
    }"#,
    );
    assert!(result.unwrap_err().contains("/routing/main/default/target"));
}
