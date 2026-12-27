use super::*;

fn options(capacity: usize) -> FakeIpOptions {
    FakeIpOptions {
        ipv4_range: Some("198.18.0.0/29".into()),
        max_entries: capacity,
        ..Default::default()
    }
}

fn consistent(pool: &FakeIpPool) {
    let state = pool.state.lock();
    assert!(state.forward.len() <= state.forward.cap().get());
    let mut count = 0;
    for (name, entry) in state.forward.iter() {
        for ip in [entry.v4, entry.v6].into_iter().flatten() {
            assert_eq!(state.reverse.get(&ip), Some(name));
            count += 1;
        }
    }
    assert_eq!(count, state.reverse.len());
}

#[test]
fn cache_checks_track_missing_families_but_do_not_touch_closed_pools() {
    let pool = FakeIpPool::with_seed(&options(2), 0).unwrap();
    pool.allocate("a.example", false).unwrap();
    pool.allocate("b.example", false).unwrap();
    missing_family(&pool);
    pool.shutdown_checkpoint().unwrap();
    let revision = pool.state.lock().revision;
    assert_eq!(
        pool.allocate("b.example", false).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let state = pool.state.lock();
    assert_eq!(state.revision, revision);
    assert_eq!(state.forward.peek_mru().unwrap().0, "a.example");
}
fn missing_family(pool: &FakeIpPool) {
    let revision = pool.state.lock().revision;
    assert_eq!(
        pool.allocate("a.example", true).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    {
        let state = pool.state.lock();
        assert_eq!(state.revision, revision + 2);
        assert_eq!(state.forward.peek_mru().unwrap().0, "a.example");
    }
}
#[test]
fn full_range_reuse_not_lru_reuse() {
    let pool = FakeIpPool::with_seed(&options(2), 0).unwrap();
    let first = pool.allocate("a.example", false).unwrap();
    assert_eq!(first.to_string(), "198.18.0.2");
    for i in 3..=6 {
        let ip = pool.allocate(&format!("name{i}.example"), false).unwrap();
        assert_eq!(ip.to_string(), format!("198.18.0.{i}"));
        consistent(&pool);
    }
    assert_eq!(
        pool.restore(first).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(pool.allocate("wrap.example", false).unwrap(), first);
    assert_eq!(
        pool.restore(first).unwrap().as_deref(),
        Some("wrap.example")
    );
    consistent(&pool);
}

#[test]
fn reverse_lookup_refreshes_and_names_canonicalize() {
    let pool = FakeIpPool::with_seed(&options(2), 0).unwrap();
    let a = pool.allocate("A.Example.", false).unwrap();
    assert_eq!(pool.allocate("a.example", false).unwrap(), a);
    let b = pool.allocate("b.example", false).unwrap();
    pool.restore(a).unwrap();
    pool.allocate("c.example", false).unwrap();
    assert!(pool.restore(a).unwrap().is_some());
    assert_eq!(pool.restore(b).unwrap_err().kind(), io::ErrorKind::NotFound);
    assert!(
        pool.restore("192.0.2.1".parse().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(pool.restore("198.18.0.1".parse().unwrap()).is_err());
    consistent(&pool);
}

#[test]
fn dual_family_wrap_preserves_other_family() {
    let options = FakeIpOptions {
        ipv6_range: Some("2001:2::/126".into()),
        ..options(4)
    };
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    let a4 = pool.allocate("a.example", false).unwrap();
    let a6 = pool.allocate("a.example", true).unwrap();
    pool.allocate("b.example", true).unwrap();
    assert_eq!(pool.allocate("c.example", true).unwrap(), a6);
    assert_eq!(pool.restore(a4).unwrap().as_deref(), Some("a.example"));
    assert_eq!(pool.restore(a6).unwrap().as_deref(), Some("c.example"));
    consistent(&pool);
}

#[test]
fn bounded_churn_keeps_inverse_maps() {
    let options = FakeIpOptions {
        ipv6_range: Some("2001:2::/124".into()),
        ..options(3)
    };
    let pool = FakeIpPool::with_seed(&options, 0).unwrap();
    for i in 0..2000 {
        pool.allocate(&format!("n{}.example", i % 23), i % 3 == 0)
            .unwrap();
        consistent(&pool);
    }
}

#[test]
fn hostname_validation() {
    for invalid in [
        "",
        ".",
        "127.0.0.1.",
        "::1",
        "a..b",
        "a_b.example",
        "-a.example",
        "a-.example",
        "a\\032b.example",
    ] {
        assert!(canonical_hostname(invalid).is_none(), "{invalid}");
    }
    assert_eq!(
        canonical_hostname("XN--BCHER-KVA.Example.").as_deref(),
        Some("xn--bcher-kva.example")
    );
}

#[test]
fn validation_is_checked_and_allocation_free() {
    assert!(
        FakeIpPool::validate(&FakeIpOptions {
            ipv4_range: None,
            ipv6_range: Some("8000::/1".into()),
            max_entries: usize::MAX,
            ..Default::default()
        })
        .is_ok()
    );
    for range in ["198.18.0.0/31", "198.18.0.1/24", "2001:2::/48", "bad"] {
        assert!(
            FakeIpPool::validate(&FakeIpOptions {
                ipv4_range: Some(range.into()),
                ..options(1)
            })
            .is_err()
        );
    }
    assert!(FakeIpPool::validate(&options(0)).is_err());
    assert!(FakeIpPool::validate(&options(6)).is_err());
}

#[test]
fn persistent_capacity_fits_snapshot_read_limit() {
    let mut options = FakeIpOptions {
        ipv6_range: Some("2001:2::/64".into()),
        state_file: Some("state.json".into()),
        max_entries: (256 * 1024 * 1024 - 4096) / 700,
        ..Default::default()
    };
    assert!(FakeIpPool::validate(&options).is_ok());
    options.max_entries += 1;
    assert!(FakeIpPool::validate(&options).is_err());
    options.state_file = None;
    assert!(FakeIpPool::validate(&options).is_ok());
}
