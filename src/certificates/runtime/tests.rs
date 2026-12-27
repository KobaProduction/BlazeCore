use super::*;
use std::{net::SocketAddr, path::Path};
type Identity = rcgen::CertifiedKey<rcgen::KeyPair>;
#[test]
fn deferred_binds_require_a_known_covering_proxy_binding() {
    for (bound, requested, covered) in [
        ("127.0.0.1:18443", "127.0.0.1:18443", true),
        ("0.0.0.0:18443", "127.0.0.1:18443", true),
        ("127.0.0.1:18443", "0.0.0.0:18443", false),
        ("0.0.0.0:18443", "[::1]:18443", false),
        ("[::]:18443", "127.0.0.1:18443", false),
        ("[::]:18443", "[::1]:18443", true),
        ("127.0.0.1:18443", "127.0.0.1:18444", false),
    ] {
        let configs: Vec<ResolvedConfig> =
            crate::config::test_support::from_json(serde_json::json!([
                {"address":bound,"protocol":{"type":"socks"}}
            ]))
            .unwrap();
        assert_eq!(
            retiring_proxy_covers(&configs, requested.parse().unwrap()),
            covered
        );
    }
}

#[tokio::test]
async fn http_bind_errors_identify_source_and_address_and_preserve_kind() {
    let directory = tempfile::tempdir().unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    let mut validated = crate::config::create_server_configs(serde_json::from_value(serde_json::json!([{
            "certificate_source":"managed","type":"acme","domains":["proxy.test"],
            "directory_url":"http://127.0.0.1:9/directory","state_dir":directory.path().join("state"),
            "challenge":{"type":"http01","listen":[address]}
        }])).unwrap()).unwrap();
    let error = Registry::prepare(&mut validated, None).await.err().unwrap();
    assert_busy(error, address);
    let mut registry = prepare_retiring(&mut validated, address).await;
    assert_busy(registry.bind_pending().await.unwrap_err(), address);
    drop(reserved);
    registry.bind_pending().await.unwrap();
    registry.shutdown().await;
}
fn assert_busy(error: io::Error, address: SocketAddr) {
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(
        error
            .to_string()
            .contains(&format!("managed HTTP-01 bind at {address}"))
    );
}
async fn prepare_retiring(validated: &mut ValidatedConfigs, address: SocketAddr) -> Registry {
    let retiring: Vec<ResolvedConfig> = crate::config::test_support::from_json(serde_json::json!([
        {"address":address,"protocol":{"type":"socks"}}
    ]))
    .unwrap();
    Registry::prepare_with_retiring(validated, None, &retiring)
        .await
        .unwrap()
}
fn config(dir: &std::path::Path) -> ValidatedConfigs {
    let tls = serde_json::json!({
        "type":"tls","default_tls_target":{"certificate_source":"shared","protocol":{"type":"socks"}}
    });
    let value = serde_json::json!([
        {"certificate_source":"shared","type":"files","cert":dir.join("cert.pem"),"key":dir.join("key.pem")},
        {"address":"127.0.0.1:18443","protocol":tls},
        {"address":"127.0.0.1:18444","protocol":tls}
    ]);
    crate::config::create_server_configs(serde_json::from_value(value).unwrap()).unwrap()
}

#[tokio::test]
async fn http_shutdown_allows_immediate_rebind_and_restart() {
    tokio::time::timeout(Duration::from_secs(10), restart())
        .await
        .unwrap();
}
async fn restart() {
    let directory = tempfile::tempdir().unwrap();
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let configs = serde_json::json!([{
        "certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
        "directory_url": "http://127.0.0.1:9/directory", "state_dir": directory.path().join("state"),
        "challenge": {"type": "http01", "listen": [address.to_string()]}
    }]);
    for _ in 0..2 {
        check_restart(&configs, address).await;
    }
}
async fn check_restart(configs: &serde_json::Value, address: SocketAddr) {
    let mut validated = crate::config::create_server_configs(
        serde_json::from_value(serde_json::to_value(configs).unwrap()).unwrap(),
    )
    .unwrap();
    let mut registry = Registry::prepare(&mut validated, None).await.unwrap();
    registry.start().await;
    check_http(address).await;
    registry.shutdown().await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(address).unwrap();
    let rebound = socket.listen(128).unwrap();
    let Spec::Acme(config) = &validated.certificates[0].spec else {
        unreachable!()
    };
    let lock = acme::lock_state(config).unwrap();
    drop((rebound, lock));
}
async fn check_http(address: SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 404 "));
}
#[tokio::test]
async fn one_worker_is_reused_and_removal_cancels_it() {
    let dir = tempfile::tempdir().unwrap();
    let first = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    write_pair(dir.path(), &first);
    let mut validated = config(dir.path());
    let mut old = Registry::prepare(&mut validated, None).await.unwrap();
    assert_eq!(old.workers.len(), 1);
    old.start().await;
    tokio::task::yield_now().await;
    let mut next = reuse(&old, dir.path()).await;
    check_rotation(dir.path(), &first, &validated).await;
    old.shutdown().await;
    assert!(!next.workers[0].task.lock().as_ref().unwrap().is_finished());
    let task = next.workers[0].task.lock().as_ref().unwrap().abort_handle();
    next.shutdown().await;
    assert!(task.is_finished());
}
async fn reuse(old: &Registry, dir: &Path) -> Registry {
    let mut replacement = config(dir);
    let next = Registry::prepare(&mut replacement, Some(old))
        .await
        .unwrap();
    next.start().await;
    assert_eq!(next.workers.len(), 1);
    assert!(Arc::ptr_eq(&old.workers[0], &next.workers[0]));
    next
}
fn write_pair(dir: &Path, identity: &Identity) {
    std::fs::write(dir.join("cert.pem"), identity.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), identity.signing_key.serialize_pem()).unwrap();
}
async fn check_rotation(dir: &Path, first: &Identity, validated: &ValidatedConfigs) {
    let second = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), second.cert.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        validated.certificates[0].current().unwrap().cert[0],
        *first.cert.der()
    );
    std::fs::write(dir.join("key.pem"), second.signing_key.serialize_pem()).unwrap();
    wait_cert(&validated.certificates[0], &second).await;
    assert_eq!(
        validated.certificates[0].current().unwrap().cert[0],
        *second.cert.der()
    );
}
async fn wait_cert(source: &Source, identity: &Identity) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while source.current().unwrap().cert[0] != *identity.cert.der() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
#[cfg(unix)]
async fn file_watches_follow_symlink_replacement_and_release_on_stop() {
    tokio::time::timeout(Duration::from_secs(10), follow_links())
        .await
        .unwrap();
}
#[cfg(unix)]
async fn follow_links() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let first = write_directory(&a);
    let second = write_directory(&b);
    let current = dir.path().join("current");
    symlink(&a, &current).unwrap();
    let mut validated = config(&current);
    let mut registry = Registry::prepare(&mut validated, None).await.unwrap();
    registry.start().await;
    tokio::task::yield_now().await;
    change_link(dir.path(), &b, &current);
    let source = &validated.certificates[0];
    wait_cert(source, &second).await;
    check_unchanged(source, &b, &first, &second).await;
    registry.shutdown().await;
    check_stopped(source, &b, &first, &second).await;
}
#[cfg(unix)]
fn write_directory(dir: &Path) -> Identity {
    std::fs::create_dir(dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    write_pair(dir, &cert);
    cert
}
#[cfg(unix)]
fn change_link(dir: &Path, b: &Path, current: &Path) {
    use std::os::unix::fs::symlink;
    symlink(b, dir.join("next")).unwrap();
    std::fs::rename(dir.join("next"), current).unwrap();
}
#[cfg(unix)]
async fn check_unchanged(source: &Source, b: &Path, first: &Identity, second: &Identity) {
    let unchanged = source.current().unwrap();
    std::fs::write(b.join("cert.pem"), second.cert.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(Arc::ptr_eq(&source.current().unwrap(), &unchanged));
    std::fs::remove_file(b.join("key.pem")).unwrap();
    std::fs::write(b.join("cert.pem"), first.cert.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(Arc::ptr_eq(&source.current().unwrap(), &unchanged));
    std::fs::write(b.join("new.key"), first.signing_key.serialize_pem()).unwrap();
    std::fs::rename(b.join("new.key"), b.join("key.pem")).unwrap();
    wait_cert(source, first).await;
}
#[cfg(unix)]
async fn check_stopped(source: &Source, b: &Path, first: &Identity, second: &Identity) {
    std::fs::write(b.join("cert.pem"), second.cert.pem()).unwrap();
    std::fs::write(b.join("key.pem"), second.signing_key.serialize_pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(source.current().unwrap().cert[0], *first.cert.der());
}
#[tokio::test]
async fn changed_acme_trust_replaces_worker_only_after_successful_preparation() {
    let directory = tempfile::tempdir().unwrap();
    let ca_path = directory.path().join("ca.crt");
    let first = rcgen::generate_simple_self_signed(vec!["ca.test".into()]).unwrap();
    std::fs::write(&ca_path, first.cert.pem()).unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let make = || trust_config(directory.path(), &ca_path, address);
    let mut old = check_trust(&make, &ca_path).await;
    check_trust_change(&make, &ca_path, &old).await;
    old.shutdown().await;
    assert!(TcpListener::bind(address).await.is_ok());
}
fn trust_config(dir: &Path, ca_path: &Path, address: SocketAddr) -> io::Result<ValidatedConfigs> {
    crate::config::create_server_configs(
        serde_json::from_value(
            serde_json::to_value(serde_json::json!([{
                "certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
                "directory_url": "http://127.0.0.1:9/directory", "state_dir": dir.join("state"),
                "ca_cert": ca_path, "challenge": {"type": "http01", "listen": [address.to_string()]}
            }]))
            .unwrap(),
        )
        .unwrap(),
    )
}
async fn check_trust(make: impl Fn() -> io::Result<ValidatedConfigs>, ca_path: &Path) -> Registry {
    let mut validated = make().unwrap();
    let old = Registry::prepare(&mut validated, None).await.unwrap();
    let mut unchanged = make().unwrap();
    let reused = Registry::prepare(&mut unchanged, Some(&old)).await.unwrap();
    assert!(Arc::ptr_eq(&old.workers[0], &reused.workers[0]));
    drop(reused);
    std::fs::write(ca_path, "incomplete").unwrap();
    assert!(make().is_err());
    old
}
async fn check_trust_change(
    make: impl Fn() -> io::Result<ValidatedConfigs>,
    ca_path: &Path,
    old: &Registry,
) {
    let digest = old.workers[0].source.trust_digest.clone();
    let second = rcgen::generate_simple_self_signed(vec!["ca.test".into()]).unwrap();
    std::fs::write(ca_path, second.cert.pem()).unwrap();
    let mut validated = make().unwrap();
    let candidate = Registry::prepare(&mut validated, Some(old)).await.unwrap();
    assert!(!Arc::ptr_eq(&old.workers[0], &candidate.workers[0]));
    assert!(Arc::ptr_eq(
        old.workers[0].lock.as_ref().unwrap(),
        candidate.workers[0].lock.as_ref().unwrap()
    ));
    assert_eq!(old.workers[0].source.trust_digest, digest);
    assert_ne!(candidate.workers[0].source.trust_digest, digest);
    drop(candidate);
}
#[tokio::test]
async fn acme_preparation_rollback_and_storage_handoff() {
    tokio::time::timeout(Duration::from_secs(5), handoff())
        .await
        .unwrap();
}
async fn handoff() {
    let directory = tempfile::tempdir().unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let make = |contacts: &str, state: &str| managed(directory.path(), address, contacts, state);
    let mut validated = make("", "state");
    let mut old = Registry::prepare(&mut validated, None).await.unwrap();
    assert!(TcpListener::bind(address).await.is_err());
    let source = old.workers[0].source.clone();
    seed_challenge(&old, source.clone()).await;
    abandon(&make, &old, &source).await;
    let mut next = activate(&make, &old, &source).await;
    old.shutdown().await;
    migrate(&make, &mut next).await;
    assert!(TcpListener::bind(address).await.is_ok());
    check_clean(&make).await;
}
async fn check_clean(make: &Factory<'_>) {
    let mut clean = make("", "state");
    Registry::prepare(&mut clean, None)
        .await
        .unwrap()
        .shutdown()
        .await;
}
fn managed(dir: &Path, address: SocketAddr, contacts: &str, state: &str) -> ValidatedConfigs {
    let contacts: Vec<_> = (!contacts.is_empty())
        .then_some(contacts)
        .into_iter()
        .collect();
    let value = serde_json::json!([{
        "certificate_source":"managed","type":"acme","domains":["proxy.test"],
        "directory_url":"http://127.0.0.1:9/directory","state_dir":dir.join(state),
        "contacts":contacts,"challenge":{"type":"http01","listen":[address]}
    }]);
    crate::config::create_server_configs(serde_json::from_value(value).unwrap()).unwrap()
}
async fn seed_challenge(old: &Registry, source: Arc<Source>) {
    source.challenges.write().push(challenge::Pending {
        domain: "proxy.test".into(),
        token: "test".into(),
        authorization: "test.authorization".into(),
        expires: std::time::Instant::now() + Duration::from_secs(60),
        tls: None,
    });
    let old_source = source.clone();
    *old.workers[0].task.lock() = Some(tokio::spawn(async move {
        let _cleanup = challenge::Cleanup(old_source);
        std::future::pending::<()>().await;
    }));
    tokio::task::yield_now().await;
}
type Factory<'a> = dyn Fn(&str, &str) -> ValidatedConfigs + 'a;
async fn abandon(make: &Factory<'_>, old: &Registry, source: &Source) {
    let mut other = make("", "state");
    assert!(Registry::prepare(&mut other, None).await.is_err());
    let mut replacement = make("mailto:changed@example.invalid", "state");
    let abandoned = Registry::prepare(&mut replacement, Some(old))
        .await
        .unwrap();
    drop(abandoned);
    assert_eq!(source.challenges.read().len(), 1);
    assert!(!old.workers[0].task.lock().as_ref().unwrap().is_finished());
}
async fn activate(make: &Factory<'_>, old: &Registry, source: &Source) -> Registry {
    let mut replacement = make("mailto:changed@example.invalid", "state");
    let next = Registry::prepare(&mut replacement, Some(old))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        old.workers[0].lock.as_ref().unwrap(),
        next.workers[0].lock.as_ref().unwrap()
    ));
    assert!(Arc::ptr_eq(
        &old.workers[0].listeners.lock()[0],
        &next.workers[0].listeners.lock()[0]
    ));
    next.start().await;
    assert!(source.challenges.read().is_empty());
    assert!(old.workers[0].task.lock().is_none());
    next
}
async fn migrate(make: &Factory<'_>, next: &mut Registry) {
    let mut replacement = make("", "new-state");
    let abandoned = Registry::prepare(&mut replacement, Some(next))
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(
        next.workers[0].lock.as_ref().unwrap(),
        abandoned.workers[0].lock.as_ref().unwrap()
    ));
    drop(abandoned);
    assert!(!next.workers[0].task.lock().as_ref().unwrap().is_finished());
    commit_migration(make, next).await;
}
async fn commit_migration(make: &Factory<'_>, next: &mut Registry) {
    let mut replacement = make("", "new-state");
    let mut migrated = Registry::prepare(&mut replacement, Some(next))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &next.workers[0].listeners.lock()[0],
        &migrated.workers[0].listeners.lock()[0]
    ));
    migrated.start().await;
    assert!(next.workers[0].task.lock().is_none());
    next.shutdown().await;
    migrated.shutdown().await;
}
