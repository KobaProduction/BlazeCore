use super::*;
use crate::config::ValidatedConfigs;
use serde_json::{Value, json};
type Case = (&'static str, Value);
pub(super) fn references() {
    let dir = tempfile::tempdir().unwrap();
    let good = managed_config(dir.path());
    for (pointer, value) in invalid_names().into_iter().chain(invalid_challenges()) {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            compile(&bad).is_err(),
            "accepted invalid field at {pointer}"
        );
    }
    check_binding(&good);
}
fn invalid_names() -> Vec<Case> {
    vec![
        (
            "/inbounds/proxy/protocol/tls_targets/proxy.test/certificate_source",
            json!("missing"),
        ),
        ("/certificates/public/domains", json!(["*.proxy.test"])),
        ("/certificates/public/domains", json!(["other.test"])),
        (
            "/certificates/public/domains",
            json!(["proxy.test", "proxy.test"]),
        ),
    ]
}
fn invalid_challenges() -> Vec<Case> {
    vec![
        ("/certificates/public/challenge", json!({"type":"dns01"})),
        (
            "/certificates/public/challenge",
            json!({"type":"http01","listen":["127.0.0.1:18443"]}),
        ),
        (
            "/certificates/public/challenge",
            json!({"type":"http01","listen":[]}),
        ),
        (
            "/certificates/public/directory_url",
            json!("http://ca.test"),
        ),
    ]
}
fn check_binding(good: &Value) {
    let mut bad = good.clone();
    bad["inbounds"]["proxy"]["protocol"]["tls_targets"]["proxy.test"]["cert"] = json!("secret");
    assert!(compile(&bad).is_err());
    bad["inbounds"]["proxy"]["protocol"]["tls_targets"]["proxy.test"] =
        json!({"protocol":{"type":"socks"}});
    assert!(compile(&bad).is_err());
    let duplicate = format!(
        r#"{{"version":1,"certificates":{{"public":{},"public":{}}}}}"#,
        good["certificates"]["public"], good["certificates"]["public"]
    );
    assert!(crate::config::load_config_str(&duplicate).is_err());
}

fn shared_entry(state: &Path, sni: &str) -> Value {
    let mut config = managed_config(state);
    let entry = &mut config["inbounds"]["proxy"];
    let protocol = entry["protocol"].take();
    entry["internal_inbounds"] = json!({"child":{"routing":"main","protocol":protocol}});
    entry["protocol"] = json!({
        "type":"tls", "passthrough_targets":{(sni):{"inbound":"child"}}
    });
    config
}

fn assert_uncovered(config: &Value) {
    let error = compile(config).err().unwrap().to_string();
    assert!(error.contains("TLS-ALPN-01 requires"), "{error}");
}

#[test]
fn tls_alpn_coverage_requires_sni_to_reach_the_internal_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = shared_entry(dir.path(), "PrOxY.Test");
    compile(&config).unwrap();
    config["certificates"]["public"]["domains"] = json!(["proxy.test", "other.test"]);
    assert_uncovered(&config);
    let mut config = shared_entry(dir.path(), "other.test");
    assert_uncovered(&config);
    config["inbounds"]["proxy"]["protocol"]["default_tls_target"] =
        json!({"certificate_source":"public","protocol":{"type":"socks"}});
    compile(&config).unwrap();
}

#[test]
fn tls_alpn_coverage_rejects_default_when_reality_intercepts_sni() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = shared_entry(dir.path(), "PROXY.test");
    let entry = &mut config["inbounds"]["proxy"];
    entry["protocol"]["default_tls_target"] =
        json!({"certificate_source":"public","protocol":{"type":"socks"}});
    entry["internal_inbounds"]["child"]["protocol"] = json!({
        "type":"tls", "reality_targets":{"proxy.test":{
            "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "dest":"proxy.test:443", "protocol":{"type":"socks"}
        }}
    });
    assert_uncovered(&config);
    expose_child_socket(&mut config);
    assert_uncovered(&config);
}

fn expose_child_socket(config: &mut Value) {
    let entry = &mut config["inbounds"]["proxy"];
    let mut socket = entry
        .as_object_mut()
        .unwrap()
        .remove("internal_inbounds")
        .unwrap()["child"]
        .take();
    socket["listen"] = json!("127.0.0.1:18444");
    config["inbounds"]["child"] = socket;
}

#[test]
fn tls_alpn_coverage_checks_the_child_source_before_its_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = shared_entry(dir.path(), "proxy.test");
    let child = &mut config["inbounds"]["proxy"]["internal_inbounds"]["child"]["protocol"];
    let managed = child["tls_targets"]["proxy.test"].take();
    let pair = certificate();
    child["tls_targets"]["proxy.test"] = json!({
        "cert":pair.cert.pem(),"key":pair.signing_key.serialize_pem(),"protocol":{"type":"socks"}
    });
    child["default_tls_target"] = managed;
    assert_uncovered(&config);
    let child = &mut config["inbounds"]["proxy"]["internal_inbounds"]["child"]["protocol"];
    child["tls_targets"] = json!({});
    compile(&config).unwrap();
}

pub(super) fn errors() {
    let dir = tempfile::tempdir().unwrap();
    let good = managed_config(&dir.path().join("state"));
    for (field, value) in [
        ("challenge", json!({"type":"http-01"})),
        ("domain", json!(["proxy.test"])),
        ("storage", json!("unsupported")),
    ] {
        let mut config = good.clone();
        config["certificates"]["public"][field] = value;
        let error = compile(&config).err().unwrap().to_string();
        assert!(error.contains("public"), "{error}");
    }
    check_ca(dir.path(), good);
    check_files(dir.path());
}
fn check_ca(dir: &Path, good: Value) {
    let ca = dir.join("missing-ca.pem");
    let mut config = good;
    config["certificates"]["public"]["ca_cert"] = json!(ca);
    let error = compile(&config).err().unwrap().to_string();
    assert!(
        error.contains("public")
            && error.contains("ca_cert")
            && error.contains(ca.to_str().unwrap()),
        "{error}"
    );
}
fn check_files(dir: &Path) {
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let spec = Spec::Files {
        cert: Input::File(cert_path.clone()),
        key: Input::File(key_path.clone()),
    };
    missing_cert(&cert_path, &spec);
    let cert = certificate();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    missing_key(&key_path, &spec);
    check_expiry(cert_path, key_path, spec, cert);
}
fn missing_cert(cert_path: &Path, spec: &Spec) {
    let error = Source::new("@files-3".into(), spec.clone())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("@files-3")
            && error.contains("certificate file")
            && error.contains(cert_path.to_str().unwrap()),
        "{error}"
    );
}
fn missing_key(key_path: &Path, spec: &Spec) {
    let error = Source::new("@files-3".into(), spec.clone())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("private key file") && error.contains(key_path.to_str().unwrap()),
        "{error}"
    );
}
fn check_expiry(
    cert_path: PathBuf,
    key_path: PathBuf,
    spec: Spec,
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
) {
    let mut params = rcgen::CertificateParams::new(vec!["proxy.test".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let expired = params.self_signed(&cert.signing_key).unwrap();
    std::fs::write(&cert_path, expired.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let error = Source::new("@files-3".into(), spec)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("not currently valid")
            && error.contains(cert_path.to_str().unwrap())
            && error.contains(key_path.to_str().unwrap()),
        "{error}"
    );
    assert!(!error.contains("PRIVATE KEY"));
}

pub(super) async fn preparation() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("blocked");
    let state = parent.join("state");
    let mut config = managed_config(&state);
    config["certificates"]["public"]["challenge"] =
        serde_json::json!({"type":"http01","listen":["127.0.0.1:18080"]});
    let mut validated = compile(&config).unwrap();
    std::fs::write(&parent, "not a directory").unwrap();
    check_blocked(&mut validated, &state).await;
    std::fs::remove_file(&parent).unwrap();
    invalid_state(&validated, &state);
    check_invalid(&mut validated, &state).await;
}
async fn check_blocked(validated: &mut ValidatedConfigs, state: &Path) {
    let error = Registry::prepare(validated, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("public")
            && error.contains("state_dir")
            && error.contains(state.to_str().unwrap()),
        "{error}"
    );
}
fn invalid_state(validated: &ValidatedConfigs, state: &Path) {
    let Spec::Acme(config) = &validated.certificates[0].spec else {
        unreachable!()
    };
    let lock = acme::lock_state(config).unwrap();
    std::fs::write(state.join("state.json"), "PRIVATE STATE MUST NOT APPEAR").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            state.join("state.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    drop(lock);
}
async fn check_invalid(validated: &mut ValidatedConfigs, state: &Path) {
    let error = Registry::prepare(validated, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("public")
            && error.contains("state_dir")
            && error.contains(state.to_str().unwrap())
            && error.contains("invalid ACME durable state"),
        "{error}"
    );
    assert!(!error.contains("PRIVATE STATE"));
}
pub(super) fn secrets() {
    let secret = "PRIVATE KEY CONTENT MUST NOT APPEAR";
    for field in ["cert", "key", "ca_cert"] {
        for value in [
            format!("  -----BEGIN PRIVATE KEY----- {secret}"),
            format!("not-a-path\n{secret}"),
        ] {
            check_secret(field, value, secret);
        }
    }
}
fn entry(field: &str) -> Value {
    if field == "ca_cert" {
        serde_json::json!({
            "certificate_source": "managed", "type": "acme",
            "domains": ["proxy.test"], "directory_url": "https://ca.test/directory",
            "state_dir": "/missing/state",
            "challenge": {"type": "http01", "listen": ["127.0.0.1:18080"]}
        })
    } else {
        serde_json::json!({"certificate_source":"managed", "type":"files", "cert":"/missing/cert.pem", "key":"/missing/key.pem"})
    }
}
fn check_secret(field: &str, value: String, secret: &str) {
    let mut entry = entry(field);
    entry[field] = value.into();
    let mut configs: Vec<Config> =
        serde_json::from_value(serde_json::to_value(vec![entry]).unwrap()).unwrap();
    for error in [
        crate::config::pem_candidate_dependencies(&mut configs).unwrap_err(),
        crate::config::pem_reload_dependencies(&mut configs).unwrap_err(),
        configure(&mut configs).unwrap_err(),
    ] {
        let error = error.to_string();
        assert!(
            error.contains("managed") && error.contains(field) && error.contains("file path"),
            "{error}"
        );
        assert!(!error.contains(secret), "{error}");
    }
}
pub(super) async fn compatibility() {
    let dir = tempfile::tempdir().unwrap();
    let cert = certificate();
    write_pair(dir.path(), &cert);
    for named in [false, true] {
        let target = legacy_target(dir.path(), named);
        check_paths(dir.path(), named, &target).await;
        check_inline(target, &cert);
    }
}
fn legacy_target(dir: &Path, named: bool) -> Value {
    serde_json::to_value(serde_json::json!({
        "address": "127.0.0.1:18443", "protocol": {"type":"tls", "default_tls_target": {
            "cert": if named {"chain".to_owned()} else {dir.join("cert.pem").display().to_string()},
            "key": if named {"private".to_owned()} else {dir.join("key.pem").display().to_string()},
            "protocol": {"type":"socks"}
        }}
    }))
    .unwrap()
}
async fn check_paths(dir: &Path, named: bool, target: &Value) {
    let mut values = vec![target.clone()];
    if named {
        for (name, path) in [
            ("chain", "cert.pem"),
            ("chain-alias", "cert.pem"),
            ("private", "key.pem"),
        ] {
            values.push(serde_json::to_value(json!({"pem":name,"path":dir.join(path)})).unwrap());
        }
    }
    let configs: Vec<Config> = serde_json::from_value(serde_json::Value::Array(values)).unwrap();
    let (configs, _) = crate::config::convert_cert_paths(configs).await.unwrap();
    let server = crate::config::create_server_configs(configs).unwrap();
    assert_eq!(server.certificates.len(), 1);
}
fn check_inline(mut target: Value, cert: &rcgen::CertifiedKey<rcgen::KeyPair>) {
    target["protocol"]["default_tls_target"]["cert"] = serde_json::Value::String(cert.cert.pem());
    target["protocol"]["default_tls_target"]["key"] =
        serde_json::Value::String(cert.signing_key.serialize_pem());
    let configs: Vec<Config> =
        serde_json::from_value(serde_json::Value::Array(vec![target])).unwrap();
    assert!(
        crate::config::create_server_configs(configs)
            .unwrap()
            .certificates
            .is_empty()
    );
}
