use super::*;
pub(super) fn secret() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path(), ChallengeConfig::TlsAlpn01);
    let _lock = lock_state(&config).unwrap();
    initial_state(&config).unwrap();
    #[cfg(unix)]
    permissions(&config);
    let secret = "PRIVATE KEY MUST NOT APPEAR";
    std::fs::write(
        config.state_dir.join("state.json"),
        format!("{{broken:{secret}"),
    )
    .unwrap();
    let error = load(&config).err().unwrap().to_string();
    assert!(error.contains("invalid ACME durable state"));
    assert!(!error.contains(secret));
}
fn config(directory: &Path, challenge: ChallengeConfig) -> AcmeConfig {
    AcmeConfig {
        domains: vec!["proxy.test".into()],
        directory_url: "http://127.0.0.1:9/directory".into(),
        state_dir: directory.join("state"),
        terms_of_service: None,
        contacts: vec![],
        challenge,
        ca_cert: None,
    }
}
#[cfg(unix)]
fn permissions(config: &AcmeConfig) {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&config.state_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(config.state_dir.join("state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
fn http(directory: &Path) -> AcmeConfig {
    config(
        directory,
        ChallengeConfig::Http01 {
            listen: vec!["127.0.0.1:18080".parse().unwrap()],
        },
    )
}
pub(super) fn identity() {
    let directory = tempfile::tempdir().unwrap();
    let config = http(directory.path());
    let _lock = lock_state(&config).unwrap();
    initial_state(&config).unwrap();
    let before = std::fs::read(config.state_dir.join("state.json")).unwrap();
    for changed in [false, true] {
        check_domains(&config, changed);
    }
    let mut candidate = config.clone();
    candidate.directory_url = "http://127.0.0.1:8/directory".into();
    assert!(
        validate_state(&candidate)
            .unwrap_err()
            .to_string()
            .contains("identity differs")
    );
    assert_eq!(
        std::fs::read(config.state_dir.join("state.json")).unwrap(),
        before
    );
}
fn check_domains(config: &AcmeConfig, changed: bool) {
    let mut candidate = config.clone();
    if changed {
        candidate.domains = vec!["other.test".into()];
    }
    let configs = serde_json::from_value(
        serde_json::to_value(vec![crate::config::Config::CertificateSource(
            super::super::super::NamedSource {
                certificate_source: "managed".into(),
                source: super::super::super::SourceConfig::Acme(candidate),
            },
        )])
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        crate::config::create_server_configs(configs).is_err(),
        changed
    );
}
#[cfg(unix)]
pub(super) fn nonregular() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path(), ChallengeConfig::TlsAlpn01);
    let _lock = lock_state(&config).unwrap();
    std::fs::create_dir(config.state_dir.join("state.json")).unwrap();

    let check_error = validate_state(&config).unwrap_err();
    let load_error = load(&config).err().unwrap();
    for error in [check_error, load_error] {
        assert!(
            error
                .to_string()
                .contains("state files must be regular files")
        );
    }
}
#[cfg(unix)]
pub(super) fn service() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let directory = tempfile::tempdir().unwrap();
    let config = http(directory.path());
    let lock = lock_state(&config).unwrap();
    initial_state(&config).unwrap();
    drop(lock);
    let state_path = config.state_dir.join("state.json");
    let before = std::fs::read(&state_path).unwrap();
    std::os::unix::fs::chown(&state_path, Some(65534), None).unwrap();
    std::os::unix::fs::chown(&config.state_dir, Some(65534), None).unwrap();
    check_service_config(&config);
    assert!(load(&config).is_err());
    assert!(lock_state(&config).is_err());
    assert_eq!(std::fs::read(&state_path).unwrap(), before);
}
#[cfg(unix)]
fn check_service_config(config: &AcmeConfig) {
    let configs = vec![crate::config::Config::CertificateSource(
        super::super::super::NamedSource {
            certificate_source: "managed".into(),
            source: super::super::super::SourceConfig::Acme(config.clone()),
        },
    )];
    crate::config::create_server_configs(configs).unwrap();
}
