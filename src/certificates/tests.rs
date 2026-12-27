use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn certificate() -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap()
}

fn write_pair(dir: &Path, cert: &rcgen::CertifiedKey<rcgen::KeyPair>) {
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
}

fn file_source(dir: &Path) -> Arc<Source> {
    Source::new(
        "test".into(),
        Spec::Files {
            cert: Input::File(dir.join("cert.pem")),
            key: Input::File(dir.join("key.pem")),
        },
    )
    .unwrap()
}

#[test]
fn file_updates_are_atomic_and_recover() {
    let dir = tempfile::tempdir().unwrap();
    let first = certificate();
    let second = certificate();
    write_pair(dir.path(), &first);
    let source = file_source(dir.path());
    assert!(!source.refresh_files().unwrap());
    let old = source.current().unwrap();
    assert_invalid_pair(dir.path(), &second, &source, &old);
    std::fs::write(
        dir.path().join("next.key"),
        second.signing_key.serialize_pem(),
    )
    .unwrap();
    std::fs::rename(dir.path().join("next.key"), dir.path().join("key.pem")).unwrap();
    assert!(source.refresh_files().unwrap());
    assert_eq!(source.current().unwrap().cert[0], *second.cert.der());
    assert!(!source.refresh_files().unwrap());
    assert!(!format!("{source:?}").contains("PRIVATE KEY"));
}
fn assert_invalid_pair(
    dir: &Path,
    second: &rcgen::CertifiedKey<rcgen::KeyPair>,
    source: &Source,
    old: &Arc<CertifiedKey>,
) {
    std::fs::write(dir.join("cert.pem"), second.cert.pem()).unwrap();
    assert!(source.refresh_files().is_err());
    assert!(Arc::ptr_eq(&source.current().unwrap(), old));
    std::fs::write(
        dir.join("key.pem"),
        "-----BEGIN PRIVATE KEY-----\nincomplete",
    )
    .unwrap();
    assert!(source.refresh_files().is_err());
    std::fs::remove_file(dir.join("key.pem")).unwrap();
    assert!(source.refresh_files().is_err());
    assert!(Arc::ptr_eq(&source.current().unwrap(), old));
}

#[cfg(unix)]
#[test]
fn symlink_replacement_and_expiry() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    let first = certificate();
    let second = certificate();
    write_pair(&a, &first);
    write_pair(&b, &second);
    symlink(&a, dir.path().join("current")).unwrap();
    let source = file_source(&dir.path().join("current"));
    symlink(&b, dir.path().join("next")).unwrap();
    std::fs::rename(dir.path().join("next"), dir.path().join("current")).unwrap();
    assert!(source.refresh_files().unwrap());
    assert_eq!(source.current().unwrap().cert[0], *second.cert.der());
    source.material.write().as_mut().unwrap().not_after = now() - 1;
    assert!(source.current().is_none());
}

fn managed_config(state: &Path) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
    "certificates":{"public":managed_source(state)},
        "inbounds": {
            "proxy": {
                "listen": "127.0.0.1:18443",
                "protocol": {
                    "type": "tls",
                    "tls_targets": {
                        "proxy.test": {"certificate_source":"public","protocol":{"type":"socks"}}
                    }
                },
                "routing": "main"
            }
        },
        "routing": {"main":{"default":{"type":"route","target":"direct"}}}
    })
}

fn managed_source(state: &Path) -> serde_json::Value {
    serde_json::json!({
                    "type": "acme",
                    "domains": ["proxy.test"],
                    "directory_url": "http://127.0.0.1:9/directory",
                    "state_dir": state,
                    "terms_of_service": "https://ca.test/terms",
                    "challenge": {"type":"tls_alpn01"}
    })
}
fn compile(json: &serde_json::Value) -> io::Result<crate::config::ValidatedConfigs> {
    crate::config::create_server_configs(crate::config::load_config_str(&json.to_string())?)
}

#[test]
fn managed_validation_has_no_state_or_network_side_effects() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("not-created");
    for challenge in [
        json!({"type":"http01","listen":["127.0.0.1:18080"]}),
        json!({"type":"tls_alpn01"}),
    ] {
        let mut config = managed_config(&state);
        config["certificates"]["public"]["challenge"] = challenge;
        let validated = compile(&config).unwrap();
        assert_eq!(validated.certificates.len(), 1);
        assert!(validated.certificates[0].current().is_none());
        assert!(!state.exists());
    }
}

#[test]
fn managed_directory_urls_reject_http_uri_normalization() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("not-created");
    let mut config = managed_config(&state);
    for directory in [
        "https://ca.test/dir ectory",
        " https://ca.test/directory",
        "https://ca.test/directory ",
        "https://ca.test/dir\tectory",
    ] {
        assert!(url::Url::parse(directory).is_ok());
        assert!(http::Request::builder().uri(directory).body(()).is_err());
        config["certificates"]["public"]["directory_url"] = directory.into();
        assert!(compile(&config).is_err(), "accepted {directory:?}");
    }
    check_directories(&mut config);
    assert!(!state.exists());
}
fn check_directories(config: &mut serde_json::Value) {
    for directory in [
        "https://ca.test/dir%20ectory",
        "http://[::1]:9000/directory",
    ] {
        config["certificates"]["public"]["directory_url"] = directory.into();
        compile(config).unwrap();
    }
}

mod schema;
#[test]
fn managed_schema_references_and_coverage() {
    schema::references();
}
#[test]
fn source_errors_identify_schema_fields_names_and_files() {
    schema::errors();
}
#[tokio::test]
async fn state_preparation_errors_identify_source_and_storage_path() {
    schema::preparation().await;
}
#[test]
fn source_paths_reject_pasted_secrets_before_dependency_discovery() {
    schema::secrets();
}
#[tokio::test]
async fn legacy_paths_named_pems_and_inline_remain_supported() {
    schema::compatibility().await;
}

fn tls_base(source: &Arc<Source>, alpn: &str) -> Arc<rustls::ServerConfig> {
    Arc::new(
        crate::rustls_config_util::try_create_server_config(
            crate::rustls_config_util::ServerTlsIdentity {
                cert_bytes: &[],
                key_bytes: &[],
                source: Some(source),
            },
            crate::rustls_config_util::ServerTlsSettings {
                ca_cert_bytes: vec![],
                alpn_protocols: &[alpn.to_owned()],
                client_fingerprints: &[],
                key_exchange_groups: &Default::default(),
            },
        )
        .unwrap(),
    )
}

mod chains;
#[tokio::test]
async fn p521_signed_chains_validate_and_rotate() {
    chains::p521().await;
}
#[test]
fn rsa_signed_chain_validation_checks_order_and_acme_domains() {
    chains::rsa();
}

fn tls_client(
    certs: &[&rcgen::CertifiedKey<rcgen::KeyPair>],
    alpn: &str,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.cert.der().clone()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    Arc::new(config)
}

mod rotation;
#[test]
fn late_session_tickets_cannot_cross_certificate_generations() {
    rotation::tickets();
}
#[tokio::test]
async fn live_tls_rotation_keeps_existing_tunnel_and_socket() {
    rotation::tls().await;
}
#[tokio::test]
async fn live_quic_rotation_keeps_existing_connection_and_endpoint() {
    rotation::quic().await;
}
