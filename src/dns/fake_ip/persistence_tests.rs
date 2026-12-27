use super::super::FakeIpPool;
use super::*;
use crate::dns::fake_ip::FakeIpOptions;

fn options(path: &Path) -> FakeIpOptions {
    FakeIpOptions {
        state_file: Some(path.to_path_buf()),
        ipv6_range: Some("2001:2::/112".into()),
        ..Default::default()
    }
}

#[test]
fn owner_drop_releases_lock_despite_an_inherited_descriptor() {
    let directory = tempfile::tempdir().unwrap();
    let options = options(&directory.path().join("state.json"));
    let pool = FakeIpPool::new(&options).unwrap();
    let inherited = pool.store.as_ref().unwrap()._lock.try_clone().unwrap();
    assert!(FakeIpPool::new(&options).is_err());
    drop(pool);
    let replacement = FakeIpPool::new(&options).unwrap();
    drop(inherited);
    assert!(FakeIpPool::new(&options).is_err());
    drop(replacement);
    assert!(FakeIpPool::new(&options).is_ok());
}

#[cfg(unix)]
#[test]
fn nonregular_snapshot_is_rejected_and_releases_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = options(&path);
    std::fs::create_dir(&path).unwrap();

    let error = FakeIpPool::new(&options).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("snapshot must be a regular file")
    );

    std::fs::remove_dir(&path).unwrap();
    assert!(FakeIpPool::new(&options).is_ok());
}

#[test]
fn long_snapshot_owner_can_reopen_after_checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let options = FakeIpOptions {
        max_entries: 1,
        ..options(&directory.path().join("state.json"))
    };
    let owner = "a\n\"".repeat(4096);
    let pool = FakeIpPool::new_scoped(&options, &owner).unwrap();
    let ip = pool.allocate("a.test", false).unwrap();
    pool.checkpoint().unwrap();
    drop(pool);
    let pool = FakeIpPool::new_scoped(&options, &owner).unwrap();
    assert_eq!(pool.restore(ip).unwrap().as_deref(), Some("a.test"));
}

#[test]
fn snapshot_owner_and_capacity_must_fit_before_writing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = FakeIpOptions {
        ipv4_range: Some("198.0.0.0/8".into()),
        max_entries: MAX_PERSISTENT_ENTRIES,
        ..options(&path)
    };
    let error = FakeIpPool::new_scoped(&options, &"a".repeat(8192)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("owner and capacity exceed size bound")
    );
    assert!(!path.exists());
}

#[test]
fn snapshot_reader_enforces_configured_entry_capacity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = FakeIpOptions {
        max_entries: 2,
        ..options(&path)
    };
    fill(&options);
    exceed(&path, options.max_entries);
    let error = FakeIpPool::with_seed(&options, 0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("exceeds configured entry count"));
}
fn fill(options: &FakeIpOptions) {
    let pool = FakeIpPool::with_seed(options, 0).unwrap();
    let first = pool.allocate("first.test", false).unwrap();
    let second = pool.allocate("second.test", false).unwrap();
    pool.checkpoint().unwrap();
    drop(pool);

    let pool = FakeIpPool::with_seed(options, 0).unwrap();
    assert_eq!(pool.restore(first).unwrap().as_deref(), Some("first.test"));
    assert_eq!(
        pool.restore(second).unwrap().as_deref(),
        Some("second.test")
    );
    drop(pool);
}
fn exceed(path: &Path, limit: usize) {
    let mut snapshot = read_snapshot(File::open(path).unwrap(), limit).unwrap();
    snapshot.max_entries += 1;
    snapshot.entries.push((
        "third.test".to_owned(),
        Entry {
            v4: Some("198.18.1.50".parse().unwrap()),
            v6: None,
        },
    ));
    std::fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
}
#[test]
fn snapshot_reader_preserves_field_validation() {
    for json in [
        r#"{"entries":[],"max_entries":2,"owner":"test","version":2}"#,
        r#"[2,"test",null,null,2,null,null,[]]"#,
    ] {
        assert!(read_snapshot(json.as_bytes(), 2).is_ok());
    }
    reject_invalid();
}
fn reject_invalid() {
    for (json, expected) in [
        (
            r#"{"version":2,"owner":"test","max_entries":2,"entries":[],"extra":null}"#,
            "unknown field",
        ),
        (
            r#"{"version":2,"owner":"test","max_entries":2,"entries":[],"entries":[]}"#,
            "duplicate field",
        ),
        (
            r#"{"version":2,"owner":"test","max_entries":2,"entries":[]} {}"#,
            "trailing characters",
        ),
    ] {
        let error = read_snapshot(json.as_bytes(), 2).err().unwrap();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn unchanged_checkpoint_does_not_rewrite_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = options(&path);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    pool.allocate("a.test", false).unwrap();
    pool.checkpoint().unwrap();
    let old_time = backdate(&path);
    pool.checkpoint().unwrap();
    assert_eq!(modified(&path), old_time);
    drop(pool);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    pool.checkpoint().unwrap();
    assert_eq!(modified(&path), old_time);
    pool.allocate("b.test", false).unwrap();
    pool.checkpoint().unwrap();
    assert_ne!(modified(&path), old_time);
    let snapshot = read_snapshot(File::open(path).unwrap(), options.max_entries).unwrap();
    assert!(snapshot.entries.iter().any(|(name, _)| name == "b.test"));
}
fn backdate(path: &Path) -> std::time::SystemTime {
    let old_time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(old_time))
        .unwrap();
    old_time
}
fn modified(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path).unwrap().modified().unwrap()
}
#[test]
fn cache_hits_and_restores_checkpoint_lru_order() {
    for restore in [false, true] {
        lru_order(restore);
    }
}
fn lru_order(restore: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let mut options = options(&path);
    options.max_entries = 2;
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let first = pool.allocate("first.test", false).unwrap();
    let second = pool.allocate("second.test", false).unwrap();
    pool.checkpoint().unwrap();
    if restore {
        assert_eq!(pool.restore(first).unwrap().as_deref(), Some("first.test"));
    } else {
        assert_eq!(pool.allocate("first.test", false).unwrap(), first);
    }
    pool.checkpoint().unwrap();
    drop(pool);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    pool.allocate("third.test", false).unwrap();
    assert!(pool.restore(second).is_err());
    assert_eq!(pool.restore(first).unwrap().as_deref(), Some("first.test"));
}
#[test]
fn failed_checkpoint_keeps_changes_pending() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = options(&path);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    pool.allocate("first.test", false).unwrap();
    pool.checkpoint().unwrap();
    let second = pool.allocate("second.test", false).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(pool.checkpoint().is_err());
    std::fs::remove_dir(&path).unwrap();
    pool.checkpoint().unwrap();
    drop(pool);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    assert_eq!(
        pool.restore(second).unwrap().as_deref(),
        Some("second.test")
    );
}

#[test]
fn checkpoint_restores_dual_family_maps_and_reserved_cursors() {
    let directory = tempfile::tempdir().unwrap();
    let options = options(&directory.path().join("state.json"));
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let v4 = pool.allocate("a.test", false).unwrap();
    let v6 = pool.allocate("a.test", true).unwrap();
    pool.checkpoint().unwrap();
    drop(pool);
    let pool = FakeIpPool::new(&options).unwrap();
    assert_eq!(pool.restore(v4).unwrap().as_deref(), Some("a.test"));
    assert_eq!(pool.restore(v6).unwrap().as_deref(), Some("a.test"));
    assert_eq!(
        pool.allocate("b.test", false).unwrap().to_string(),
        "198.18.1.2"
    );
    assert_eq!(
        pool.allocate("b.test", true).unwrap().to_string(),
        "2001:2::102"
    );
}

#[test]
fn crash_skips_uncheckpointed_batch_and_second_family_cannot_erase_reservation() {
    let directory = tempfile::tempdir().unwrap();
    let options = options(&directory.path().join("state.json"));
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let v4 = pool.allocate("a.test", false).unwrap();
    pool.allocate("a.test", true).unwrap();
    let later = pool.allocate("b.test", false).unwrap();
    drop(pool);
    let pool = FakeIpPool::new(&options).unwrap();
    assert_eq!(pool.restore(v4).unwrap().as_deref(), Some("a.test"));
    assert_eq!(
        pool.restore(later).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        pool.allocate("after.test", false).unwrap().to_string(),
        "198.18.1.2"
    );
}

#[test]
fn wrap_reservation_invalidates_persisted_old_owners() {
    let directory = tempfile::tempdir().unwrap();
    let options = FakeIpOptions {
        ipv4_range: Some("198.18.0.0/29".into()),
        ipv6_range: None,
        max_entries: 5,
        ..options(&directory.path().join("state.json"))
    };
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let first = pool.allocate("a.test", false).unwrap();
    for i in 0..4 {
        pool.allocate(&format!("n{i}.test"), false).unwrap();
    }
    pool.checkpoint().unwrap();
    assert_eq!(pool.allocate("reused.test", false).unwrap(), first);
    drop(pool);
    let pool = FakeIpPool::new(&options).unwrap();
    assert_eq!(
        pool.restore(first).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn rejects_double_owner_corruption_and_incompatible_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let mut options = options(&path);
    let pool = FakeIpPool::new(&options).unwrap();
    assert!(FakeIpPool::new(&options).is_err());
    pool.checkpoint().unwrap();
    drop(pool);
    options.max_entries -= 1;
    assert!(FakeIpPool::new(&options).is_err());
    std::fs::write(&path, b"{}").unwrap();
    assert!(FakeIpPool::new(&options).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"{}");
}

#[test]
fn state_files_cannot_use_reserved_lock_suffix() {
    let directory = tempfile::tempdir().unwrap();
    let original = options(&directory.path().join("state.json"));
    for name in [
        "state.json.lock",
        "state.json.LOCK",
        ".lock",
        "state.lock.lock",
    ] {
        let path = directory.path().join(name);
        reject_reserved(&path);
    }
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    let _original_pool = FakeIpPool::new(&original).unwrap();
    assert!(FakeIpPool::new(&original).is_err());
}
fn reject_reserved(path: &Path) {
    let colliding = options(path);
    for error in [
        FakeIpPool::validate(&colliding).unwrap_err(),
        FakeIpPool::new(&colliding).unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("suffix .lock is reserved"));
    }
    assert!(!path.exists());
}
#[test]
fn preparation_is_nonwriting_and_snapshot_owner_is_checked() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = options(&path);
    let pool = FakeIpPool::new_scoped(&options, "owner-a").unwrap();
    assert!(!path.exists());
    pool.checkpoint().unwrap();
    drop(pool);
    assert!(FakeIpPool::new_scoped(&options, "owner-b").is_err());
    assert!(FakeIpPool::new_scoped(&options, "owner-a").is_ok());
}

#[test]
fn small_persistent_ranges_skip_instead_of_reserving_a_full_cycle() {
    for prefix in [24, 25, 26, 27, 28, 29] {
        skip_window(prefix);
    }
    let directory = tempfile::tempdir().unwrap();
    let options = FakeIpOptions {
        ipv4_range: Some("198.18.0.0/30".into()),
        ipv6_range: None,
        max_entries: 1,
        ..options(&directory.path().join("one.json"))
    };
    assert!(FakeIpPool::new(&options).is_err());
}
fn skip_window(prefix: u32) {
    let directory = tempfile::tempdir().unwrap();
    let options = FakeIpOptions {
        ipv4_range: Some(format!("198.18.0.0/{prefix}")),
        ipv6_range: None,
        max_entries: 1,
        ..options(&directory.path().join("state.json"))
    };
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let first = pool.allocate("first.test", false).unwrap();
    drop(pool);
    let pool = FakeIpPool::new(&options).unwrap();
    assert_ne!(pool.allocate("second.test", false).unwrap(), first);
}
#[test]
fn restart_after_a_full_window_does_not_immediately_recycle_recent_answers() {
    for prefix in [24, 25, 26, 27, 28, 29] {
        for clean in [false, true] {
            reopen(prefix, clean);
        }
    }
}
fn reopen(prefix: u32, clean: bool) {
    let directory = tempfile::tempdir().unwrap();
    let options = window(directory.path(), prefix);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let count = ((1usize << (32 - prefix)) - 3) / 2;
    let issued: Vec<_> = (0..=count)
        .map(|i| pool.allocate(&format!("n{i}.test"), false).unwrap())
        .collect();
    if clean {
        pool.shutdown_checkpoint().unwrap();
    }
    drop(pool);
    let pool = FakeIpPool::new(&options).unwrap();
    let next = pool.allocate("after.test", false).unwrap();
    assert!(!issued.iter().rev().take(count).any(|ip| *ip == next));
    if clean {
        consecutive(&issued, next);
    }
}
fn window(directory: &Path, prefix: u32) -> FakeIpOptions {
    FakeIpOptions {
        ipv4_range: Some(format!("198.18.0.0/{prefix}")),
        ipv6_range: None,
        max_entries: (1usize << (32 - prefix)) - 3,
        ..options(&directory.join("state.json"))
    }
}
fn consecutive(issued: &[IpAddr], next: IpAddr) {
    let IpAddr::V4(previous) = issued.last().unwrap() else {
        panic!()
    };
    assert_eq!(next, IpAddr::V4((u32::from(*previous) + 1).into()));
}
#[test]
fn alternating_families_keep_both_reservations_and_shutdown_freezes_allocation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.json");
    let options = options(&path);
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    pool.allocate("a.test", false).unwrap();
    pool.allocate("a.test", true).unwrap();
    let saved = std::fs::read(&path).unwrap();
    for i in 0..10 {
        pool.allocate(&format!("b{i}.test"), false).unwrap();
        pool.allocate(&format!("b{i}.test"), true).unwrap();
    }
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    pool.shutdown_checkpoint().unwrap();
    assert!(pool.allocate("a.test", false).is_err());
    assert!(pool.allocate("after.test", true).is_err());
}
