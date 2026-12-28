use super::{Batch, ValidatedInboundTag};
use serde_json::{Value, json};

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

fn managed_document(tag: &str, protocol: Value) -> Value {
    let admin_path = if cfg!(windows) {
        r"\\.\pipe\blazecore-0123456789abcdef0123456789abcdef"
    } else {
        "/tmp/test-admin.sock"
    };
    json!({
        "version": 1,
        "inbounds": {
            (tag): {"listen":"127.0.0.1:8080","routing":"main","protocol":protocol},
            "static-proxy": {"listen":"127.0.0.1:8081","routing":"main","protocol":{"type":"mixed"}},
        },
        "routing":{"main":{"default":{"type":"route","target":"direct"}}},
        "management":{"listeners":{"admin":{"path":admin_path,"secret":"x".repeat(32),"management_api":true}}},
    })
}

fn compile_managed_inbound(
    mode: Option<&str>,
    tag: &str,
    protocol: Value,
) -> Result<Option<Vec<ValidatedInboundTag>>, String> {
    let mut document = managed_document(tag, protocol);
    if let Some(mode) = mode {
        document["managed_access"] = json!(mode);
    }
    let mut batch = Batch::default();
    batch.add(&document.to_string(), None)?;
    let source = batch.resolve()?;
    let configs = source.compile()?;
    source.managed_access_tags(&configs)
}

#[test]
fn managed_inbound_tagging_requires_explicit_native_mode_and_exact_valid_name() {
    let protocol = json!({"type":"vless","managed_users":true});
    assert!(
        compile_managed_inbound(None, "name", protocol.clone())
            .unwrap()
            .is_none()
    );
    let tags = compile_managed_inbound(Some("tagged"), "Exact.tag-A", protocol.clone())
        .unwrap()
        .unwrap();
    assert_eq!(
        tags.iter()
            .map(ValidatedInboundTag::as_str)
            .collect::<Vec<_>>(),
        ["Exact.tag-A"]
    );
    assert!(compile_managed_inbound(Some("typo"), "name", protocol.clone()).is_err());
    assert!(compile_managed_inbound(Some("tagged"), "invalid/name", protocol).is_err());
}

#[test]
fn tagged_mode_rejects_managed_non_vless_instead_of_falling_back() {
    let trojan = json!({"type":"trojan","managed_users":true});
    assert!(
        compile_managed_inbound(None, "legacy", trojan.clone())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        compile_managed_inbound(Some("tagged"), "legacy", trojan).unwrap_err(),
        "unsupported_tagged_managed_protocol at /inbounds"
    );
}

#[test]
fn tagged_internal_xhttp_uses_child_identity_without_exposing_a_listener() {
    let edge = json!({"type":"http_router","routes":[
        {"path_prefix":"/down","action":{"type":"forward","inbound":"managed-child"}}
    ]});
    let mut document = managed_document("entry", edge);
    document["managed_access"] = json!("tagged");
    document["inbounds"]["entry"]["internal_inbounds"] = json!({
        "managed-child":{"routing":"main","protocol":{"type":"xhttp","path":"/down",
            "protocol":{"type":"vless","managed_users":true}}}
    });
    let mut batch = Batch::default();
    batch.add(&document.to_string(), None).unwrap();
    let source = batch.resolve().unwrap();
    let configs = source.compile().unwrap();
    let tags = source.managed_access_tags(&configs).unwrap().unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].as_str(), "managed-child");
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
