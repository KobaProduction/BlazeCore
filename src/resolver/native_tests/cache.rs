use super::*;
pub(super) async fn errors() {
    for failure in [
        Err(std::io::Error::from_raw_os_error(libc::EMFILE)),
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "fake name not found",
        )),
        Ok(vec![]),
        Ok(vec![
            "0.0.0.0:0".parse().unwrap(),
            "[::]:0".parse().unwrap(),
        ]),
    ] {
        error_case(failure).await;
    }
}
fn expected(failure: &LookupReply) -> (std::io::ErrorKind, Option<i32>, String) {
    match failure {
        Err(error) => (error.kind(), error.raw_os_error(), error.to_string()),
        Ok(_) => (
            std::io::ErrorKind::Other,
            None,
            "DNS lookup returned no addresses for example.test".into(),
        ),
    }
}
async fn error_case(failure: LookupReply) {
    let (kind, errno, message) = expected(&failure);
    let (resolver, lookup) = fixture(60);
    let mut owner = resolver.resolve_location(&location(80));
    let mut waiter = resolver.resolve_location(&location(443));
    assert!(futures::poll!(&mut owner).is_pending());
    assert!(futures::poll!(&mut waiter).is_pending());
    assert_eq!(lookup.calls(), 1);
    lookup.reply(failure);
    let first_error = owner.await.unwrap_err();
    // A new flight can start before an old subscriber consumes its error.
    complete_lookup(&resolver, &lookup, 8080).await;
    let second_error = waiter.await.unwrap_err();
    for error in [first_error, second_error] {
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), errno);
        assert_eq!(error.to_string(), message);
    }
    assert_eq!(lookup.calls(), 2);
    assert_idle(&resolver, &lookup);
}
pub(super) async fn age() {
    assert_eq!(CachingNativeResolver::DEFAULT_RESULT_TIMEOUT_SECS, 60);
    for window in [CachingNativeResolver::DEFAULT_RESULT_TIMEOUT_SECS, 7] {
        age_case(window).await;
    }
}
async fn age_case(window: u64) {
    let (resolver, lookup) = fixture(window);
    let mut first = resolver.resolve_location(&location(80));
    assert!(futures::poll!(&mut first).is_pending());
    tokio::time::advance(Duration::from_secs(120)).await;
    lookup.reply(Ok(candidates()));
    first.await.unwrap();
    tokio::time::advance(Duration::from_secs(window) - Duration::from_nanos(1)).await;
    assert_eq!(
        ready_result(resolver.resolve_location(&location(443))).unwrap(),
        native_addrs_with_port(&candidates(), 443)
    );
    assert_eq!(lookup.calls(), 1);
    tokio::time::advance(Duration::from_nanos(1)).await;
    refresh(&resolver, &lookup).await;
}
async fn refresh(resolver: &CachingNativeResolver, lookup: &FakeLookup) {
    let mut refreshed = resolver.resolve_location(&location(443));
    assert!(futures::poll!(&mut refreshed).is_pending());
    assert!(resolver.state.lock().cache.is_empty());
    lookup.reply(Ok(vec!["192.0.2.99:0".parse().unwrap()]));
    assert_eq!(
        refreshed.await.unwrap(),
        vec!["192.0.2.99:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(lookup.calls(), 2);
    assert_idle(resolver, lookup);
}
pub(super) async fn disabled() {
    let (resolver, lookup) = fixture(0);
    let mut first = resolver.resolve_location(&location(80));
    let mut second = resolver.resolve_location(&location(443));
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    assert_eq!(lookup.calls(), 1);
    lookup.reply(Ok(candidates()));
    first.await.unwrap();
    second.await.unwrap();
    assert_eq!(lookup.calls(), 1);
    assert!(resolver.state.lock().cache.is_empty());
    complete_lookup(&resolver, &lookup, 80).await;
    assert_eq!(lookup.calls(), 2);
    assert!(resolver.state.lock().cache.is_empty());
    assert_idle(&resolver, &lookup);
}

pub(super) async fn seeded() {
    let (resolver, lookup) = fixture(0);
    let seeded = seed(&resolver);
    complete_lookup(&resolver, &lookup, 80).await;
    complete_lookup(&resolver, &lookup, 443).await;
    assert_eq!(lookup.calls(), 2);
    assert!(Arc::ptr_eq(
        &resolver
            .state
            .lock()
            .cache
            .peek(location(0).address())
            .unwrap()
            .addrs,
        &seeded,
    ));
    assert_idle(&resolver, &lookup);
}
fn seed(resolver: &CachingNativeResolver) -> Arc<[SocketAddr]> {
    let seeded: Arc<[SocketAddr]> = Arc::from(vec!["192.0.2.99:0".parse().unwrap()]);
    resolver.state.lock().cache.put(
        location(0).address().clone(),
        CachedResolveResult {
            completed_at: tokio::time::Instant::now(),
            addrs: seeded.clone(),
        },
    );
    seeded
}
pub(super) async fn expired() {
    let (resolver, lookup) = fixture(7);
    complete_lookup(&resolver, &lookup, 80).await;
    tokio::time::advance(Duration::from_secs(7)).await;
    for failure in [
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
        Ok(vec![]),
    ] {
        let mut refresh = resolver.resolve_location(&location(443));
        assert!(futures::poll!(&mut refresh).is_pending());
        lookup.reply(failure);
        assert!(refresh.await.is_err());
        assert!(resolver.state.lock().cache.is_empty());
        assert_idle(&resolver, &lookup);
    }
    complete_lookup(&resolver, &lookup, 443).await;
    assert_eq!(lookup.calls(), 4);
    assert_idle(&resolver, &lookup);
}

pub(super) async fn overflow() {
    let (resolver, lookup) = fixture(0);
    let _permits = resolver
        .participants
        .acquire_many(CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS as u32)
        .await
        .unwrap();
    complete_lookup(&resolver, &lookup, 80).await;
    assert_eq!(lookup.calls(), 1);
    assert!(resolver.state.lock().cache.is_empty());
    assert!(resolver.state.lock().inflight.is_empty());
    assert_eq!(lookup.active.load(Ordering::Relaxed), 0);
}

pub(super) async fn eviction() {
    let (resolver, lookup) = fixture(60);
    resolver
        .state
        .lock()
        .cache
        .resize(NonZeroUsize::new(2).unwrap());
    populate(&resolver, &lookup).await;
    verify(&resolver);
    assert_eq!(lookup.calls(), 3);
    let evicted = NetLocation::new(Address::Hostname("EXAMPLE.test".into()), 443);
    let mut retry = resolver.resolve_location(&evicted);
    assert!(futures::poll!(&mut retry).is_pending());
    lookup.reply(Ok(candidates()));
    retry.await.unwrap();
    assert_eq!(lookup.calls(), 4);
    assert_idle(&resolver, &lookup);
}
async fn populate(resolver: &CachingNativeResolver, lookup: &FakeLookup) {
    for (host, expect_lookup) in [
        ("example.test", true),
        ("EXAMPLE.test", true),
        ("example.test", false),
        ("example.test.", true),
    ] {
        let target = NetLocation::new(Address::Hostname(host.into()), 443);
        let mut future = resolver.resolve_location(&target);
        if expect_lookup {
            assert!(futures::poll!(&mut future).is_pending());
            lookup.reply(Ok(candidates()));
        }
        ready_result(future).unwrap();
    }
}
fn verify(resolver: &CachingNativeResolver) {
    let state = resolver.state.lock();
    assert_eq!(state.cache.len(), 2);
    assert!(
        state
            .cache
            .contains(&Address::Hostname("example.test".into()))
    );
    assert!(
        !state
            .cache
            .contains(&Address::Hostname("EXAMPLE.test".into()))
    );
    assert!(
        state
            .cache
            .contains(&Address::Hostname("example.test.".into()))
    );
}
pub(super) fn capacity() {
    let resolver = CachingNativeResolver::new();
    let mut state = resolver.state.lock();
    for index in 0..=CACHING_NATIVE_RESOLVER_CACHE_CAPACITY {
        state.cache.put(
            Address::Hostname(format!("{index}.test")),
            CachedResolveResult {
                completed_at: tokio::time::Instant::now(),
                addrs: Arc::from(candidates()),
            },
        );
    }
    assert_eq!(state.cache.len(), CACHING_NATIVE_RESOLVER_CACHE_CAPACITY);
    assert!(!state.cache.contains(&Address::Hostname("0.test".into())));
}
