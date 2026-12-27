use super::*;
pub(super) fn ownership() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let first = Install::open(&path).unwrap();
    assert_eq!(
        Install::open(&path).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(stage_path(&path).exists());
    drop(first);
    assert!(!stage_path(&path).exists());
    std::fs::write(stage_path(&path), "interrupted download").unwrap();
    std::fs::set_permissions(stage_path(&path), std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(Install::open(&path).unwrap());
    assert!(!stage_path(&path).exists());
    assert_unsafe_rule_links_are_rejected(dir.path(), &path);
    assert_unsafe_rule_permissions_are_rejected(dir.path(), &path);
    assert_eq!(std::fs::read(&path).unwrap(), OLD);
}

fn assert_unsafe_rule_links_are_rejected(dir: &Path, path: &Path) {
    let alias = dir.join("alias");
    symlink(path, &alias).unwrap();
    assert!(Install::open(&alias).is_err());
    std::fs::remove_file(&alias).unwrap();
    symlink(dir, &alias).unwrap();
    assert!(Install::open(&alias.join("rules.json")).is_err());
    assert!(Install::open(&dir.join("../rules.json")).is_err());
    drop(Install::open(&dir.join("missing.json")).unwrap());
    let link = dir.join("hardlink");
    std::fs::hard_link(path, &link).unwrap();
    assert!(Install::open(path).is_err());
    std::fs::remove_file(&link).unwrap();
    symlink(path, stage_path(path)).unwrap();
    assert!(Install::open(path).is_err());
    std::fs::remove_file(stage_path(path)).unwrap();
    let lock = dir.join("rules.json.blazecore-update.lock");
    std::fs::remove_file(&lock).unwrap();
    symlink(path, &lock).unwrap();
    assert!(Install::open(path).is_err());
    std::fs::remove_file(&lock).unwrap();
}

fn assert_unsafe_rule_permissions_are_rejected(dir: &Path, path: &Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(Install::open(path).is_err());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Install::open(path).is_err());
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fifo = dir.join("fifo");
    let fifo_name = c_name(fifo.as_os_str()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    assert!(Install::open(&fifo).is_err());
}

pub(super) async fn cancelled() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rules", listener.local_addr().unwrap());
    let options = source(&url, &path);
    cancel(&listener, &options, &resources).await;
    assert_preserved(&path, &original);
    drop(Install::open(&path).unwrap());
}
async fn cancel(listener: &TcpListener, options: &RuleSource, resources: &Arc<ResourceScope>) {
    let path = &options.path;
    let future = update(options, Limits::default(), resources);
    tokio::pin!(future);
    tokio::select! {
        _completed = &mut future => panic!("unexpected completion: {_completed:?}"),
        _accepted = listener.accept() => {
            let _stream = _accepted.unwrap();
            assert!(!stage_path(path).exists());
            assert!(!path.parent().unwrap().join("rules.json.blazecore-update.lock").exists());
        }
    }
}
pub(super) async fn deadlines() {
    let resources = new_scope(GlobalLimits::default());
    for (mode, expected) in [
        ("headers", "header deadline"),
        ("idle", "body idle"),
        ("trickle", "overall"),
        ("tls", "connect/DNS/TLS"),
    ] {
        check_timeout(mode, expected, &resources).await;
    }
}
fn timeout_limits() -> Limits {
    Limits {
        connect: Duration::from_millis(150),
        idle: Duration::from_millis(150),
        overall: Duration::from_millis(250),
    }
}
async fn check_timeout(mode: &'static str, expected: &str, resources: &Arc<ResourceScope>) {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = timeout_url(mode, &listener);
    let fixture = tokio::spawn(stall(listener, mode));
    let limits = timeout_limits();
    let error = update(&source(&url, &path), limits, resources)
        .await
        .unwrap_err();
    fixture.abort();
    let _ = fixture.await;
    assert!(error.to_string().contains(expected), "{mode}: {error}");
    assert!(!error.to_string().contains("SECRET"));
    assert_preserved(&path, &original);
}
fn timeout_url(mode: &str, listener: &TcpListener) -> String {
    format!(
        "{}://{}/rules?SECRET",
        if mode == "tls" { "https" } else { "http" },
        listener.local_addr().unwrap()
    )
}
async fn stall(listener: TcpListener, mode: &str) {
    let (mut stream, _) = listener.accept().await.unwrap();
    if mode != "tls" {
        request(&mut stream).await;
    }
    if mode == "idle" || mode == "trickle" {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
    }
    if mode == "trickle" {
        trickle(&mut stream).await;
    } else {
        std::future::pending::<()>().await;
    }
}
async fn trickle(stream: &mut TcpStream) {
    for _ in 0..20 {
        if stream.write_all(b" ").await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
pub(super) async fn tls() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let (url, fixture) = untrusted().await;
    let error = update(&source(&url, &path), Limits::default(), &resources)
        .await
        .unwrap_err();
    fixture.await.unwrap();
    assert!(
        error.to_string().contains("TLS certificate verification"),
        "{error}"
    );
    assert!(!error.to_string().contains("SECRET"));
    assert_preserved(&path, &original);
}
fn untrusted_acceptor() -> tokio_rustls::TlsAcceptor {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let config = crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity::pem(
            certificate.cert.pem().as_bytes(),
            certificate.signing_key.serialize_pem().as_bytes(),
        ),
        crate::rustls_config_util::ServerTlsSettings::new(&Default::default()),
    )
    .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}
async fn untrusted() -> (String, tokio::task::JoinHandle<()>) {
    let acceptor = untrusted_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}/rules?QUERY_SECRET",
        listener.local_addr().unwrap().port()
    );
    let fixture = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
    });
    (url, fixture)
}
pub(super) fn failure() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let mut install = Install::open(&path).unwrap();
    install.file.write_all(VALID).unwrap();
    FAIL_RENAME.with(|flag| flag.set(true));
    assert!(install.finish(blake3::hash(VALID)).is_err());
    drop(install);
    assert_preserved(&path, &original);
    let mut install = Install::open(&path).unwrap();
    install.file.write_all(VALID).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(install.finish(blake3::hash(VALID)).is_err());
    assert!(!path.exists());
    std::fs::write(&path, "operator replacement").unwrap();
    assert!(install.finish(blake3::hash(VALID)).is_err());
    drop(install);
    assert_eq!(std::fs::read(&path).unwrap(), b"operator replacement");
}

pub(super) fn sync_error() {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let mut install = Install::open(&path).unwrap();
    install.file.write_all(VALID).unwrap();
    super::super::install::FAIL_AFTER_RENAME.with(|flag| flag.set(true));
    let outcome = install.finish(blake3::hash(VALID)).unwrap();
    assert_eq!(outcome, Outcome::DurabilityUncertain);
    assert_eq!(std::fs::read(path).unwrap(), VALID);
}

pub(super) fn sidecars() {
    for replace_lock in [false, true] {
        check_sidecar(replace_lock);
    }
}
fn check_sidecar(replace_lock: bool) {
    let dir = directory();
    let path = dir.path().join("rules.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let mut install = Install::open(&path).unwrap();
    install.file.write_all(VALID).unwrap();
    let replaced = if replace_lock {
        dir.path().join("rules.json.blazecore-update.lock")
    } else {
        stage_path(&path)
    };
    std::fs::remove_file(&replaced).unwrap();
    write_rule(&replaced, b"replacement must survive");
    assert!(install.finish(blake3::hash(VALID)).is_err());
    drop(install);
    assert_sidecar(&replaced, &path, &original);
}
fn assert_sidecar(replaced: &Path, path: &Path, original: &Metadata) {
    assert_eq!(
        std::fs::read(replaced).unwrap(),
        b"replacement must survive"
    );
    assert_eq!(std::fs::read(path).unwrap(), OLD);
    assert_eq!(stamp(&std::fs::metadata(path).unwrap()), stamp(original));
}
pub(super) fn ancestor() {
    let dir = directory();
    let parent = dir.path().join("parent");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = parent.join("rules.json");
    write_rule(&path, OLD);
    let mut install = Install::open(&path).unwrap();
    install.file.write_all(VALID).unwrap();
    let moved = dir.path().join("moved");
    std::fs::rename(&parent, &moved).unwrap();
    let decoy = dir.path().join("decoy");
    std::fs::create_dir(&decoy).unwrap();
    std::fs::write(decoy.join("rules.json"), OLD).unwrap();
    symlink(&decoy, &parent).unwrap();
    install.finish(blake3::hash(VALID)).unwrap();
    drop(install);
    assert_eq!(std::fs::read(moved.join("rules.json")).unwrap(), VALID);
    assert_eq!(std::fs::read(decoy.join("rules.json")).unwrap(), OLD);
    assert!(!stage_path(&moved.join("rules.json")).exists());
}
