use super::*;

fn change(grant: Grant) -> PreparedChange {
    PreparedChange {
        change: Change::Upsert(grant),
        keys: ProtocolKeys::default(),
    }
}

fn vmess_grant(index: u16, clock: Clock) -> (Grant, (Credential, Arc<InboundKey>)) {
    let mut uuid = [0; 16];
    uuid[..2].copy_from_slice(&index.to_be_bytes());
    let credential = vmess_key(&uuid);
    (
        Grant {
            subject: Subject(uuid),
            credentials: vec![credential],
            expires_at: clock.wall.as_secs() + 60,
        },
        (credential, Arc::new(InboundKey::new(&uuid))),
    )
}

#[test]
fn vmess_capacity_rejects_replace_and_upsert_without_applying_either() {
    let access = InboundAccess::default();
    let clock = Clock::read().unwrap();
    let (grants, vmess_keys): (Vec<_>, Vec<_>) = (0..MAX_VMESS_KEYS as u16)
        .map(|index| vmess_grant(index, clock))
        .unzip();
    let (extra, extra_key) = vmess_grant(MAX_VMESS_KEYS as u16, clock);
    let mut state = access.state.lock();
    let replace = PreparedChange {
        change: Change::Replace(grants.clone()),
        keys: ProtocolKeys {
            vmess: vmess_keys.clone(),
            ..Default::default()
        },
    };
    state
        .apply(0, [0; 32], replace, clock, &access.limits)
        .unwrap();
    let mut excess_grants = grants;
    excess_grants.push(extra.clone());
    let mut excess_keys = vmess_keys;
    excess_keys.push(extra_key.clone());
    let excess = PreparedChange {
        change: Change::Replace(excess_grants),
        keys: ProtocolKeys {
            vmess: excess_keys,
            ..Default::default()
        },
    };
    let upsert = PreparedChange {
        change: Change::Upsert(extra),
        keys: ProtocolKeys {
            vmess: vec![extra_key],
            ..Default::default()
        },
    };
    for rejected in [excess, upsert] {
        assert!(matches!(
            state.apply(1, [1; 32], rejected, clock, &access.limits),
            Err(ApplyError::VmessCapacity)
        ));
        assert_eq!(state.directory.revision(), 1);
        assert_eq!(state.vmess_keys.len(), MAX_VMESS_KEYS);
        assert_eq!(state.directory.grants().count(), MAX_VMESS_KEYS);
    }
}

#[tokio::test(start_paused = true)]
async fn renewing_an_active_grant_preserves_sessions_until_the_new_deadline() {
    let access = InboundAccess::default();
    let start = Clock::read().unwrap();
    let expires_at = start.wall.as_secs() + 10;
    let credential = vless_key(&[2; 16]);
    let grant = Grant {
        subject: Subject([1; 16]),
        credentials: vec![credential],
        expires_at,
    };
    access
        .state
        .lock()
        .apply(0, [0; 32], change(grant.clone()), start, &access.limits)
        .unwrap();
    let session = access.login(credential).unwrap();
    let task = tokio::spawn(session.run(std::future::pending::<io::Result<()>>()));
    tokio::time::advance(Duration::from_secs(2)).await;
    let renewal = Clock {
        wall: start.wall + Duration::from_secs(2),
        monotonic: Instant::now(),
    };
    let extended = Grant {
        expires_at: expires_at + 20,
        ..grant
    };
    access
        .state
        .lock()
        .apply(1, [1; 32], change(extended), renewal, &access.limits)
        .unwrap();

    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(!task.is_finished());
    assert!(access.login(credential).is_some());
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(access.login(credential).is_none());
}

fn scoped_grant(access: &InboundAccess, fingerprint: u8, ttl: u64) -> Credential {
    let credential = vless_key(&[7; 16]);
    let grant = Grant {
        subject: Subject([4; 16]),
        credentials: vec![credential],
        expires_at: Clock::read().unwrap().wall.as_secs() + ttl,
    };
    let revision = access.active_snapshot().revision;
    access
        .apply(access.epoch(), revision, [fingerprint; 32], change(grant))
        .unwrap();
    credential
}

#[tokio::test(start_paused = true)]
async fn scoped_inbound_access_revoke_and_expiry_are_local() {
    let legacy = InboundAccess::default();
    let catalog = ScopedInboundAccess::stage(&legacy, None, ["a", "b"]);
    let a = catalog.get("a").unwrap();
    let b = catalog.get("b").unwrap();
    let credential = scoped_grant(a, 1, 10);
    assert_eq!(a.epoch(), b.epoch());
    assert!(a.login(credential).is_some());
    assert!(b.login(credential).is_none());
    assert!(legacy.login(credential).is_none());
    scoped_grant(b, 2, 60);
    let expired = tokio::spawn(
        a.login(credential)
            .unwrap()
            .run(std::future::pending::<io::Result<()>>()),
    );
    let revoked = tokio::spawn(
        b.login(credential)
            .unwrap()
            .run(std::future::pending::<io::Result<()>>()),
    );
    tokio::time::advance(Duration::from_secs(12)).await;
    assert!(expired.await.unwrap().is_err());
    assert_eq!(a.active_snapshot().revision, 1);
    assert!(a.active_snapshot().subjects.is_empty());
    assert_eq!(b.active_snapshot().subjects.len(), 1);
    assert!(!revoked.is_finished());
    scoped_grant(a, 4, 60);
    let unaffected = a.login(credential).unwrap();
    let revoke = PreparedChange {
        change: Change::Revoke(Subject([4; 16])),
        keys: ProtocolKeys::default(),
    };
    b.apply(b.epoch(), 1, [3; 32], revoke).unwrap();
    assert!(revoked.await.unwrap().is_err());
    assert!(b.active_snapshot().subjects.is_empty());
    assert_eq!(b.snapshot().subjects.len(), 1);
    assert!(!unaffected.revoked.is_cancelled());
    assert!(a.login(credential).is_some());
}

#[tokio::test(start_paused = true)]
async fn scoped_inbound_access_retirement_cannot_replay_a_removed_tag() {
    let legacy = InboundAccess::default();
    let old = ScopedInboundAccess::stage(&legacy, None, ["keep", "remove"]);
    let removed = old.get("remove").unwrap();
    let credential = scoped_grant(removed, 1, 60);
    let session = removed.login(credential).unwrap();
    let current = ScopedInboundAccess::stage(&legacy, Some(&old), ["keep"]);
    assert!(Arc::ptr_eq(
        old.get("keep").unwrap(),
        current.get("keep").unwrap()
    ));
    assert!(
        removed.login(credential).is_some(),
        "unpublished preparation changed live access"
    );
    old.retire_replaced_by(&current);
    assert!(session.revoked.is_cancelled());
    assert!(removed.login(credential).is_none());
    let revoke = PreparedChange {
        change: Change::Revoke(Subject([4; 16])),
        keys: ProtocolKeys::default(),
    };
    assert!(matches!(
        removed.apply(removed.epoch(), 0, [1; 32], revoke),
        Err(ApplyError::WrongEpoch)
    ));
    let next = ScopedInboundAccess::stage(&legacy, Some(&current), ["keep", "remove"]);
    let readded = next.get("remove").unwrap();
    assert!(!Arc::ptr_eq(removed, readded));
    assert_eq!(readded.active_snapshot().revision, 0);
    assert!(readded.login(credential).is_none());
}

#[test]
fn scoped_inbound_access_shares_bounded_session_permits() {
    let legacy = InboundAccess::default();
    let catalog = ScopedInboundAccess::stage(&legacy, None, ["a", "b"]);
    let a = catalog.get("a").unwrap();
    let b = catalog.get("b").unwrap();
    let credential = scoped_grant(a, 1, 60);
    scoped_grant(b, 2, 60);
    let mut sessions = (0..SESSION_LIMIT)
        .map(|_| a.login(credential).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        a.active_snapshot().subjects[0].active_sessions,
        SESSION_LIMIT
    );
    assert_eq!(b.active_snapshot().subjects[0].active_sessions, 0);
    assert!(b.login(credential).is_none());
    drop(sessions.pop());
    assert!(b.login(credential).is_some());
}

#[test]
fn scoped_inbound_access_releases_retired_account_capacity() {
    let legacy = InboundAccess::default();
    let _reserved = legacy.limits.reserve_accounts(MAX_SUBJECTS - 1).unwrap();
    let old = ScopedInboundAccess::stage(&legacy, None, ["a", "b"]);
    let a = old.get("a").unwrap();
    let b = old.get("b").unwrap();
    let credential = scoped_grant(a, 1, 60);
    let grant = Grant {
        subject: Subject([4; 16]),
        credentials: vec![credential],
        expires_at: Clock::read().unwrap().wall.as_secs() + 60,
    };
    assert!(matches!(
        b.apply(b.epoch(), 0, [2; 32], change(grant.clone())),
        Err(ApplyError::Change(
            blazecore_domain::inbound_access::Error::Capacity
        ))
    ));
    assert_eq!(b.active_snapshot().revision, 0);
    let current = ScopedInboundAccess::stage(&legacy, Some(&old), ["b"]);
    old.retire_replaced_by(&current);
    b.apply(b.epoch(), 0, [2; 32], change(grant)).unwrap();
    assert!(b.login(credential).is_some());
}

#[test]
fn vmess_capacity_is_checked_before_preparing_credentials() {
    let grant = GrantInput {
        subject: String::new(),
        credentials: (0..=MAX_VMESS_KEYS)
            .map(|_| CredentialInput::Vmess {
                uuid: String::new(),
            })
            .collect(),
        expires_at: 0,
    };
    assert!(matches!(
        GrantChange::Upsert(grant).prepare(),
        Err(PrepareError::VmessCapacity)
    ));
}
