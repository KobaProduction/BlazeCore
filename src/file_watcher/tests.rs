use super::*;

#[cfg(target_os = "macos")]
#[tokio::test]
async fn new_config_watches_ignore_delayed_creation_events() {
    for _ in 0..64 {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        std::fs::write(&path, "config").unwrap();
        let filter = EventFilter::default();
        let (tx, mut changes) = mpsc::channel(1);
        let _watcher =
            watch_excluding(std::slice::from_ref(&path), tx, None, Some(&filter)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), changes.recv())
                .await
                .is_err()
        );
        std::fs::write(&path, "config").unwrap();
        tokio::time::timeout(Duration::from_secs(2), changes.recv())
            .await
            .unwrap()
            .unwrap();
    }
}

#[test]
fn event_filter_requires_precise_nonfuture_timestamps() {
    let mut stamp = FileStamp {
        device: 1,
        inode: 2,
        mode: 0o100600,
        size: 6,
        modified: (10, 123),
        changed: (10, 456),
    };
    assert!(stamp.reliable((11, 0)));
    assert!(!stamp.reliable((10, 200)));
    assert!(!stamp.reliable((9, 0)));
    stamp.modified.1 = 1_000_000;
    stamp.changed.1 = 2_000_000;
    assert!(!stamp.reliable((11, 0)));
    stamp.changed.1 += 1;
    assert!(stamp.reliable((11, 0)));
}

#[cfg(unix)]
fn seed_pair(first: &Path, second: &Path) -> (HashSet<PathBuf>, EventFilter) {
    for path in [first, second] {
        std::fs::write(path, "before").unwrap();
        assert!(FileStamp::read(path).is_some());
    }
    let files = HashSet::from([first.to_owned(), second.to_owned()]);
    let filter = EventFilter::default();
    filter.seed(&files);
    filter.registered(&files);
    (files, filter)
}
#[cfg(unix)]
fn change_timestamp(first: &Path) {
    std::fs::File::open(first)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::new(10, 123))
        .unwrap();
}
#[cfg(unix)]
#[test]
fn event_filter_preserves_changes_across_rebuilds_and_coalesces_all_paths() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let (files, filter) = seed_pair(&first, &second);
    let before = filter.stamps.lock().clone();
    let (tx, mut changes) = mpsc::channel(1);
    filter.notify(files.iter(), &tx);
    assert!(changes.try_recv().is_err());

    std::fs::write(&first, "after").unwrap();
    std::fs::write(&second, "after").unwrap();
    filter.seed(&files);
    filter.registered(&files);
    assert_eq!(*filter.stamps.lock(), before);
    check_coalescing(&filter, &files, &tx, &mut changes);

    change_timestamp(&first);
    filter.notify(files.iter(), &tx);
    changes.try_recv().unwrap();
}

#[cfg(unix)]
fn check_coalescing(
    filter: &EventFilter,
    files: &HashSet<PathBuf>,
    tx: &mpsc::Sender<()>,
    changes: &mut mpsc::Receiver<()>,
) {
    tx.try_send(()).unwrap();
    filter.notify(files.iter(), tx);
    changes.try_recv().unwrap();
    filter.notify(files.iter(), tx);
    assert!(changes.try_recv().is_err());
}
#[cfg(unix)]
fn seed_candidate(
    filter: &EventFilter,
    first: &Path,
    original: &HashSet<PathBuf>,
    candidate: &HashSet<PathBuf>,
) {
    filter.seed(original);
    let before = filter.stamps.lock()[first];
    filter.seed(candidate);
    // A failed registration leaves the candidate read outside watcher coverage.
    assert_eq!(filter.stamps.lock().len(), 2);
    assert_eq!(filter.stamps.lock()[first], before);
}
#[cfg(unix)]
#[test]
fn event_filter_registration_failure_and_retired_callbacks_preserve_state() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    std::fs::write(&first, "first").unwrap();
    std::fs::write(&second, "second").unwrap();
    let filter = EventFilter::default();
    let original = HashSet::from([first.clone()]);
    let candidate = HashSet::from([second.clone()]);
    seed_candidate(&filter, &first, &original, &candidate);
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "second");
    std::fs::write(&second, "edited after the candidate read").unwrap();
    filter.seed(&candidate);
    filter.registered(&candidate);
    check_retired(&filter, &candidate, &original, &first);
}
#[cfg(unix)]
fn check_retired(
    filter: &EventFilter,
    candidate: &HashSet<PathBuf>,
    original: &HashSet<PathBuf>,
    first: &Path,
) {
    let (tx, mut changes) = mpsc::channel(1);
    filter.notify(candidate.iter(), &tx);
    changes
        .try_recv()
        .expect("the edit must survive a failed registration");
    filter.notify(original.iter(), &tx);
    changes.try_recv().unwrap();
    assert!(!filter.stamps.lock().contains_key(first));
    assert_eq!(filter.stamps.lock().len(), 1);
}
#[cfg(unix)]
fn check_channels(
    normal: EventFilter,
    recovery: EventFilter,
    target: PathBuf,
    tx: mpsc::Sender<()>,
    mut changes: mpsc::Receiver<()>,
) {
    std::fs::write(&target, "after").unwrap();
    recovery.notify(std::iter::once(&target), &tx);
    changes.try_recv().unwrap();
    normal.notify(std::iter::once(&target), &tx);
    changes.try_recv().unwrap();
    std::fs::remove_file(&target).unwrap();
    normal.notify(std::iter::once(&target), &tx);
    changes.try_recv().unwrap();
    std::fs::write(&target, "after").unwrap();
    normal.notify(std::iter::once(&target), &tx);
    changes.try_recv().unwrap();
}
#[cfg(unix)]
#[test]
fn event_filter_forwards_uncertain_paths_and_keeps_channels_independent() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("target");
    let link = directory.path().join("link");
    let missing = directory.path().join("missing");
    std::fs::write(&target, "before").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let files = HashSet::from([target.clone(), link.clone(), missing.clone()]);
    let normal = EventFilter::default();
    let recovery = EventFilter::default();
    normal.seed(&files);
    recovery.seed(&files);
    let (tx, mut changes) = mpsc::channel(1);
    for path in [&link, &missing] {
        for _ in 0..2 {
            normal.notify(std::iter::once(path), &tx);
            changes.try_recv().unwrap();
        }
    }
    check_channels(normal, recovery, target, tx, changes);
}
#[cfg(target_os = "macos")]
#[test]
fn stream_failure_is_fatal_for_every_registration_kind() {
    let failures: [fn() -> notify::Error; 2] = [
        || notify::Error::generic("unable to start FSEvent stream"),
        || notify::Error::io(io::ErrorKind::WouldBlock.into()),
    ];
    for failure in failures {
        check_directory_failures(failure);
        check_file_failure(failure);
    }
}
#[cfg(target_os = "macos")]
fn check_directory_failures(failure: fn() -> notify::Error) {
    let directory = PathBuf::from("directory");
    for required in [false, true] {
        let directories = HashSet::from([directory.clone()]);
        let required_directories = if required {
            directories.clone()
        } else {
            HashSet::new()
        };
        assert!(
            register_paths(
                |_| Err(failure()),
                &directories,
                &required_directories,
                &HashSet::new(),
            )
            .is_err()
        );
    }
}
#[cfg(target_os = "macos")]
fn check_file_failure(failure: fn() -> notify::Error) {
    let directory = PathBuf::from("directory");
    let file = directory.join("config.json");
    let mut registered = Vec::new();
    assert!(
        register_paths(
            |path| {
                registered.push(path.to_path_buf());
                if path == file { Err(failure()) } else { Ok(()) }
            },
            &HashSet::from([directory.clone()]),
            &HashSet::from([directory.clone()]),
            &HashSet::from([file.clone()]),
        )
        .is_err()
    );
    assert_eq!(registered, [directory.clone(), file.clone()]);
}

#[test]
fn path_local_watch_failures_retain_recovery_fallbacks() {
    let directory = PathBuf::from("directory");
    let file = directory.join("config.json");
    register_paths(
        |path| {
            let kind = if path == file {
                io::ErrorKind::NotFound
            } else {
                io::ErrorKind::PermissionDenied
            };
            Err(notify::Error::io(kind.into()))
        },
        &HashSet::from([directory.clone()]),
        &HashSet::from([directory]),
        &HashSet::from([file.clone()]),
    )
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn debounce_waits_for_quiet_after_the_last_event() {
    let (tx, mut changes) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        debounce(&mut changes, Duration::from_secs(3)).await;
    });
    tokio::task::yield_now().await;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!task.is_finished());
        tx.send(()).await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    task.await.unwrap();
}

#[tokio::test]
async fn debounce_stops_when_the_event_channel_closes() {
    let (tx, mut changes) = mpsc::channel(1);
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(1),
        debounce(&mut changes, Duration::from_secs(3)),
    )
    .await
    .unwrap();
}

#[cfg(unix)]
fn create_alias(root: &Path) -> (PathBuf, PathBuf) {
    let target = root.join("target");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, root.join("alias")).unwrap();
    let existing = root.join("alias/existing.json");
    std::fs::write(&existing, "existing").unwrap();
    let missing = target.join("missing.json");
    (existing, missing)
}
#[cfg(unix)]
#[tokio::test]
async fn directory_aliases_preserve_missing_target_notifications() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let (existing, missing) = create_alias(root);
    let (tx, mut events) = mpsc::channel(1);
    let _watcher = watch(
        &[
            existing.to_str().unwrap().to_owned(),
            missing.to_str().unwrap().to_owned(),
        ],
        tx,
    )
    .unwrap();
    std::fs::write(&missing, "created").unwrap();
    tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn system_symlinks_do_not_add_root_directory_watches() {
    let mut files = HashSet::new();
    resolve_watch_path(Path::new("/var/db/config.json"), &mut files, &mut 0).unwrap();
    assert!(files.contains(Path::new("/private/var/db/config.json")));
    assert!(!files.contains(Path::new("/var")));
    assert!(!files.contains(Path::new("/private/var")));
}

#[cfg(unix)]
#[test]
fn watch_paths_include_missing_targets_and_symlinked_parents() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("targets")).unwrap();
    std::os::unix::fs::symlink("targets", root.join("alias")).unwrap();
    std::os::unix::fs::symlink("alias/missing/config.json", root.join("config.json")).unwrap();
    let mut files = HashSet::new();
    resolve_watch_path(&root.join("config.json"), &mut files, &mut 0).unwrap();
    for path in [
        "config.json",
        "alias",
        "targets/missing",
        "targets/missing/config.json",
    ] {
        assert!(files.contains(&root.join(path)), "missing {path}");
    }
}

#[cfg(unix)]
#[test]
fn watch_paths_reject_symlink_cycles() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    std::os::unix::fs::symlink("config.json", &path).unwrap();
    assert_eq!(
        resolve_watch_path(&path, &mut HashSet::new(), &mut 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}
