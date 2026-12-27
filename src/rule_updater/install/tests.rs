use super::*;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn cache_directory_creation_preserves_existing_modes_and_contextualizes_errors() {
    const CHILD: &str = "BLAZECORE_RULE_DIRECTORY_CREATION_TEST";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "rule_updater::install::tests::cache_directory_creation_preserves_existing_modes_and_contextualizes_errors",
            CHILD,
            "1",
        );
        return;
    }
    unsafe { libc::umask(0o022) };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    assert_new_directory(&root);
    assert_blocked(&root);
    assert_existing(&root);
}
fn assert_new_directory(root: &Path) {
    let missing = root.join("missing/cache");
    create_cache_directory(&missing).unwrap();
    create_cache_directory(&missing).unwrap();
    for path in [&root.join("missing"), &missing] {
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o700);
    }
    cache_lease(&missing).unwrap();
}
fn assert_blocked(root: &Path) {
    let obstruction = root.join("file");
    std::fs::write(&obstruction, b"not a directory").unwrap();
    let blocked = obstruction.join("cache");
    let error = create_cache_directory(&blocked).unwrap_err();
    assert!(error.to_string().contains("rule_cache_dir"), "{error}");
    assert!(
        error.to_string().contains(blocked.to_str().unwrap()),
        "{error}"
    );
    assert_eq!(std::fs::read(&obstruction).unwrap(), b"not a directory");
}
fn assert_existing(root: &Path) {
    let target = root.join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o500)).unwrap();
    create_cache_directory(&target).unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    create_cache_directory(&alias).unwrap();
    assert!(cache_lease(&alias).is_err());
    assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o777, 0o500);
}

#[test]
fn non_owned_directory_can_be_opened_for_cache_paths() {
    let root = Path::new("/");
    let metadata = root.metadata().unwrap();
    let (directory, _) = checked_path(&root.join("blazecore-cache-ownership-probe")).unwrap();
    assert_eq!(directory.metadata().unwrap().uid(), metadata.uid());
}

#[test]
fn group_writable_directories_support_leased_reads_and_installs() {
    const CHILD: &str = "BLAZECORE_RULE_DIRECTORY_ACCESS_TEST";
    if std::env::var_os(CHILD).is_none() {
        // Concurrent test subprocesses can otherwise inherit the update lock between installs.
        blazecore_test_support::isolated::run_isolated(
            "rule_updater::install::tests::group_writable_directories_support_leased_reads_and_installs",
            CHILD,
            "1",
        );
        return;
    }
    unsafe { libc::umask(0o022) };
    for mode in [0o770, 0o2770, 0o3770] {
        check_group_mode(mode);
    }
}
fn check_group_mode(mode: u32) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("cache");
    create_cache_directory(&root).unwrap();
    let owner = (unsafe { libc::geteuid() } == 0).then_some(65534);
    // An inherited group outside the user's memberships can make chmod strip setgid.
    std::os::unix::fs::chown(&root, owner, Some(unsafe { libc::getegid() })).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
    create_cache_directory(&root).unwrap();
    let lease = Arc::new(cache_lease(&root).unwrap());
    let path = root.join("rules.json");
    install_twice(&path, &lease);
    assert_eq!(root.metadata().unwrap().mode() & 0o7777, mode);
    assert_eq!(lease.lock.metadata().unwrap().mode() & 0o777, 0o600);
    assert_unsafe_modes(&root, &path, lease);
}
fn install_twice(path: &Path, lease: &Arc<CacheLease>) {
    for bytes in [b"first".as_slice(), b"second"] {
        let mut install = Install::open_with_lease(path, Some(lease.clone())).unwrap();
        install.file.write_all(bytes).unwrap();
        assert_eq!(
            install.finish(blake3::hash(bytes)).unwrap(),
            Outcome::Updated
        );
        let mut contents = Vec::new();
        cache_file(path, Some(lease))
            .unwrap()
            .read_to_end(&mut contents)
            .unwrap();
        assert_eq!(contents, bytes);
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(install.lock.metadata().unwrap().mode() & 0o777, 0o600);
    }
}
fn assert_unsafe_modes(root: &Path, path: &Path, lease: Arc<CacheLease>) {
    for unsafe_mode in [0o777, 0o1777, 0o757] {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(unsafe_mode)).unwrap();
        assert!(
            lease
                .check()
                .unwrap_err()
                .to_string()
                .contains("world-writable")
        );
        assert!(cache_file(path, Some(&lease)).is_err());
        assert!(Install::open_with_lease(path, Some(lease.clone())).is_err());
    }
}
#[test]
fn cache_lease_errors_identify_the_root_and_owner_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("cache");
    let error = cache_lease(&root).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("rule_cache_dir"), "{error}");
    assert!(
        error.to_string().contains(root.to_str().unwrap()),
        "{error}"
    );

    check_conflict(&root);
}
fn check_conflict(root: &Path) {
    std::fs::create_dir(root).unwrap();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _lease = cache_lease(root).unwrap();
    let error = cache_lease(root).unwrap_err();
    assert!(
        error.to_string().contains(root.to_str().unwrap()),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("already owned by another BlazeCore process"),
        "{error}"
    );
}
#[test]
fn sidecar_names_are_reserved_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    for name in ["rules.BLAZECORE-UPDATE.LOCK", "rules.BlazeCore-Update.Tmp"] {
        let path = root.join(name);
        let error = Install::open(&path).err().unwrap();
        assert!(error.to_string().contains("reserved"), "{error}");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn execute_only_ancestors_allow_cache_reads_and_installs() {
    let dir = tempfile::tempdir().unwrap();
    let ancestor = dir.path().join("search-only");
    let parent = ancestor.join("private");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(
            File::open(&ancestor).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    let path = parent.join("rules.json");
    let result = check_search_access(&path, &ancestor, dir.path());
    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn check_search_access(path: &Path, ancestor: &Path, base: &Path) -> io::Result<()> {
    for bytes in [b"first".as_slice(), b"second"] {
        let mut install = Install::open(path)?;
        install.file.write_all(bytes)?;
        assert_eq!(install.finish(blake3::hash(bytes))?, Outcome::Updated);
        let mut contents = Vec::new();
        cache_file(path, None)?.read_to_end(&mut contents)?;
        assert_eq!(contents, bytes);
    }
    let alias = base.join("alias");
    std::os::unix::fs::symlink(ancestor, &alias)?;
    assert!(cache_file(&alias.join("private/rules.json"), None).is_err());
    Ok(())
}
#[test]
fn new_sidecars_are_private_and_usable_under_restrictive_umasks() {
    const CHILD: &str = "BLAZECORE_RULE_UMASK_TEST";
    let Some(mask) = std::env::var_os(CHILD) else {
        for mask in ["200", "400", "600", "777"] {
            eprintln!("umask {mask}");
            blazecore_test_support::isolated::run_isolated(
                "rule_updater::install::tests::new_sidecars_are_private_and_usable_under_restrictive_umasks",
                CHILD,
                mask,
            );
        }
        return;
    };
    unsafe {
        libc::umask(libc::mode_t::from_str_radix(mask.to_str().unwrap(), 8).unwrap());
    }
    assert_private_sidecars();
}
fn assert_private_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = dir.path().canonicalize().unwrap();
    let lease = cache_lease(&directory).unwrap();
    assert_eq!(lease.lock.metadata().unwrap().mode() & 0o777, 0o600);
    let path = directory.join("rules.json");
    for bytes in [b"first".as_slice(), b"second"] {
        let mut install = Install::open(&path).unwrap();
        assert_eq!(install.lock.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(install.file.metadata().unwrap().mode() & 0o777, 0o600);
        install.file.write_all(bytes).unwrap();
        assert_eq!(
            install.finish(blake3::hash(bytes)).unwrap(),
            Outcome::Updated
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn cancelled_blocking_preparation_cannot_publish_or_stall_the_runtime() {
    const CHILD: &str = "BLAZECORE_RULE_CANCELLED_PREPARATION_TEST";
    if std::env::var_os(CHILD).is_none() {
        // Isolation prevents concurrent test subprocesses from inheriting flock descriptors.
        run_cancellation_child(CHILD);
        return;
    }
    check_cancelled_preparation().await;
}
fn run_cancellation_child(child: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rule_updater::install::tests::cancelled_blocking_preparation_cannot_publish_or_stall_the_runtime",
                    "--nocapture",
                ])
                .env(child, "1")
                .output()
                .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
async fn check_cancelled_preparation() {
    let dir = blazecore_test_support::isolated::private_temp_dir().unwrap();
    let path = dir.path().join("rules.json");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let lease = Arc::new(cache_lease(dir.path()).unwrap());
    let mut install = Install::open_async(&path, Some(lease.clone()))
        .await
        .unwrap();
    install.file.write_all(b"new").unwrap();
    cancel_preparation(install, &path, dir.path(), lease).await;
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    assert!(!dir.path().join("rules.json.blazecore-update.tmp").exists());
    drop(Install::open(&path).unwrap());
    cache_lease(dir.path()).unwrap();
}
async fn cancel_preparation(
    mut install: Install,
    path: &Path,
    root: &Path,
    lease: Arc<CacheLease>,
) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(tokio::sync::Notify::new());
    let (release, receiver) = std::sync::mpsc::channel();
    install.preparation_gate = Some(PreparationGate {
        entered: entered.clone(),
        release: std::sync::Mutex::new(receiver),
        dropped: dropped.clone(),
    });
    let task = tokio::spawn(install.finish_async(blake3::hash(b"new")));
    abort_while_blocked(task, path, entered).await;
    drop(lease);
    assert!(cache_lease(root).is_err());
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), dropped.notified())
        .await
        .unwrap();
}
async fn abort_while_blocked(
    task: tokio::task::JoinHandle<io::Result<Outcome>>,
    path: &Path,
    entered: Arc<tokio::sync::Notify>,
) {
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    // The current-thread executor must remain usable while the worker is blocked.
    assert_eq!(tokio::spawn(async { 42 }).await.unwrap(), 42);
    assert_eq!(
        Install::open(path).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}
#[test]
fn replaced_root_or_lease_rejects_reads_and_installs_without_touching_replacement() {
    for replace_root in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().canonicalize().unwrap();
        let root = parent.join("cache");
        create_cache_directory(&root).unwrap();
        let path = root.join("rules.json");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let lease = Arc::new(cache_lease(&root).unwrap());
        let mut install = Install::open_with_lease(&path, Some(lease.clone())).unwrap();
        install.file.write_all(b"new").unwrap();
        let old_root = replace(&root, &path, &parent, replace_root);
        let _other = cache_lease(&root).unwrap();
        assert_lost(lease, install, &path);
        assert_preserved(&old_root, &path, &root, replace_root);
    }
}
fn replace(root: &Path, path: &Path, parent: &Path, replace_root: bool) -> PathBuf {
    if replace_root {
        let moved = parent.join("moved");
        std::fs::rename(root, &moved).unwrap();
        create_cache_directory(root).unwrap();
        std::fs::write(path, b"replacement").unwrap();
        std::fs::write(root.join("rules.json.blazecore-update.tmp"), b"other stage").unwrap();
        moved
    } else {
        std::fs::remove_file(root.join("owner.lock")).unwrap();
        root.to_owned()
    }
}
fn assert_lost(lease: Arc<CacheLease>, mut install: Install, path: &Path) {
    assert!(
        lease
            .check()
            .unwrap_err()
            .to_string()
            .contains("lease lost")
    );
    assert!(cache_file(path, Some(&lease)).is_err());
    assert!(Install::open_with_lease(path, Some(lease)).is_err());
    assert!(install.unchanged(blake3::hash(b"old")).is_err());
    assert!(install.finish(blake3::hash(b"new")).is_err());
    drop(install);
}
fn assert_preserved(old_root: &Path, path: &Path, root: &Path, replace_root: bool) {
    assert_eq!(std::fs::read(old_root.join("rules.json")).unwrap(), b"old");
    assert!(!old_root.join("rules.json.blazecore-update.tmp").exists());
    if replace_root {
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
        assert_eq!(
            std::fs::read(root.join("rules.json.blazecore-update.tmp")).unwrap(),
            b"other stage"
        );
    }
}
