use super::*;
enum OutboundCertificate<'a> {
    File(&'a Path),
    NamedFile(&'a Path),
    NamedData { name: &'a str, pem: &'a str },
}

impl OutboundCertificate<'_> {
    fn register(&self, entries: &mut Vec<Value>) -> Value {
        match self {
            OutboundCertificate::File(path) => json!(path),
            OutboundCertificate::NamedFile(path) => {
                entries.push(json!({"pem": "outbound-cert", "path": path}));
                json!("outbound-cert")
            }
            OutboundCertificate::NamedData { name, pem } => {
                entries.push(json!({"pem": name, "data": pem}));
                json!(name)
            }
        }
    }
}
fn outbound_rule(index: usize, cert: Value, key_path: &Path) -> Value {
    json!({
        "masks": format!("192.0.2.{}", index + 1),
        "action": "allow",
        "client_chain": {
            "address": "127.0.0.1:443",
            "protocol": {
                "type": "tls", "cert": cert, "key": key_path, "protocol": {"type": "socks"}
            }
        }
    })
}
async fn load_outbound_tls_config(
    config_path: &Path,
    outbounds: &[(OutboundCertificate<'_>, &Path)],
) -> Vec<Config> {
    let entries = outbound_entries(outbounds);
    std::fs::write(
        config_path,
        blazecore_test_support::config::to_string(&entries).unwrap(),
    )
    .unwrap();
    load_configs(&[config_path.to_str().unwrap().into()])
        .await
        .unwrap()
}

fn outbound_entries(outbounds: &[(OutboundCertificate<'_>, &Path)]) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut rules = Vec::new();
    for (index, (certificate, key_path)) in outbounds.iter().enumerate() {
        let cert = certificate.register(&mut entries);
        rules.push(outbound_rule(index, cert, key_path));
    }
    entries.push(json!({
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": rules
    }));
    entries
}

type PemPair<'a> = (&'a [u8], &'a [u8]);

fn assert_outbound_pems(configs: &ValidatedConfigs, expected_pairs: &[PemPair<'_>]) {
    let [ResolvedConfig::Server(server)] = configs.configs.as_slice() else {
        panic!("expected one resolved server");
    };
    let rules: Vec<_> = server
        .rules
        .iter()
        .filter(|rule| matches!(&rule.action, ResolvedRuleActionConfig::Allow { .. }))
        .collect();
    assert_eq!(rules.len(), expected_pairs.len());
    for (index, (rule, &(cert, key))) in rules.iter().zip(expected_pairs).enumerate() {
        let tls = outbound_tls(&rule.action);
        assert!(
            tls.cert.as_deref().map(str::as_bytes) == Some(cert),
            "rule {index}: resolved outbound certificate differs from the fixture"
        );
        assert!(
            tls.key.as_deref().map(str::as_bytes) == Some(key),
            "rule {index}: resolved outbound key differs from the fixture"
        );
    }
}

async fn both_compilers(configs: Vec<Config>) -> [ValidatedConfigs; 2] {
    let sync = create_server_configs(configs.clone()).unwrap();
    let asynchronous = compile_configs(configs).await.unwrap();
    [sync, asynchronous]
}
#[tokio::test]
async fn public_config_compilers_embed_named_and_inline_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let cert_path = directory.path().join("outbound.crt");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();

    for certificate in [
        OutboundCertificate::NamedFile(&cert_path),
        OutboundCertificate::File(&cert_path),
    ] {
        let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
        for validated in both_compilers(configs).await {
            assert_outbound_pems(&validated, &[(&cert, &key)]);
            assert_eq!(validated.reload_files.len(), 2);
            assert!(validated.reload_files.contains(&cert_path));
            assert!(validated.reload_files.contains(&key_path));
        }
    }
}

async fn assert_missing(configs: Vec<Config>, missing: &str) {
    let sync = create_server_configs(configs.clone());
    let asynchronous = compile_configs(configs).await;
    for (entry_point, result) in [
        ("create_server_configs", sync),
        ("compile_configs", asynchronous),
    ] {
        let error = result.err().expect("missing PEM must reject");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "{entry_point}: {error}"
        );
        assert!(
            error.to_string().contains(missing),
            "{entry_point}: {error}"
        );
    }
}
#[tokio::test]
async fn public_config_compilers_report_missing_pem_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let (cert_path, key_path) = blazecore_test_support::certs::generate_test_cert_files().unwrap();

    let missing_cert = directory.path().join("missing.crt");
    let missing_key = directory.path().join("missing.key");
    let named = OutboundCertificate::NamedFile(&missing_cert);
    let configs = load_outbound_tls_config(&config_path, &[(named, key_path.as_ref())]).await;
    assert_missing(configs, "missing.crt").await;
    let inline = OutboundCertificate::File(cert_path.as_ref());
    let configs = load_outbound_tls_config(&config_path, &[(inline, &missing_key)]).await;
    assert_missing(configs, "missing.key").await;
}
#[tokio::test]
async fn public_config_compilers_preserve_path_like_named_pem() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("outbound.json");
    let name = directory.path().join("named-certificate.pem");
    let key_path = directory.path().join("outbound.key");
    let (cert, key) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&key_path, &key).unwrap();

    let certificate = OutboundCertificate::NamedData {
        name: name.to_str().unwrap(),
        pem: std::str::from_utf8(&cert).unwrap(),
    };
    let configs = load_outbound_tls_config(&config_path, &[(certificate, &key_path)]).await;
    let (configs, loaded) = convert_cert_paths(configs).await.unwrap();
    assert_eq!(loaded, 1, "only the key is a file");
    assert_outbound_pems(&compile_configs(configs).await.unwrap(), &[(&cert, &key)]);
}

async fn colliding_sources(directory: &Path, cert_b: &[u8]) -> Vec<Config> {
    let config_path = directory.join("outbound.json");
    let cert_path = directory.join("a.crt");
    let key_a_path = directory.join("a.key");
    let key_b_path = directory.join("b.key");
    let name = format!("inlined-{}", cert_path.to_str().unwrap());
    let named = OutboundCertificate::NamedData {
        name: &name,
        pem: std::str::from_utf8(cert_b).unwrap(),
    };
    load_outbound_tls_config(
        &config_path,
        &[
            (OutboundCertificate::File(&cert_path), &key_a_path),
            (named, &key_b_path),
        ],
    )
    .await
}
#[tokio::test]
async fn public_config_compilers_keep_colliding_pem_sources_distinct() {
    let directory = tempfile::tempdir().unwrap();
    let cert_path = directory.path().join("a.crt");
    let key_a_path = directory.path().join("a.key");
    let key_b_path = directory.path().join("b.key");
    let (cert_a, key_a) = blazecore_test_support::certs::generate_test_cert().unwrap();
    let (cert_b, key_b) = blazecore_test_support::certs::generate_test_cert().unwrap();
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_a_path, &key_a).unwrap();
    std::fs::write(&key_b_path, &key_b).unwrap();
    let configs = colliding_sources(directory.path(), &cert_b).await;
    let validated = compile_configs(configs).await.unwrap();
    assert_outbound_pems(&validated, &[(&cert_a, &key_a), (&cert_b, &key_b)]);
}
