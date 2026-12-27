use super::*;
pub(super) async fn cold() {
    let (resolver, lookup) = fixture(60);
    let ports: Vec<u16> = (0..128).chain([443, u16::MAX]).collect();
    let mut futures = subscribe(&resolver, &ports).await;
    assert_eq!(lookup.calls(), 1);
    assert_eq!(lookup.calls.lock()[0], location(0));
    let mut addrs = candidates();
    addrs.insert(1, "0.0.0.0:0".parse().unwrap());
    addrs.push("[::]:0".parse().unwrap());
    lookup.reply(Ok(addrs));

    let owner = futures.remove(0);
    assert_eq!(owner.await.unwrap(), candidates());
    assert!(resolver.state.lock().inflight.is_empty());
    check_cache(&resolver);
    verify(futures, &ports[1..]).await;
    assert_eq!(lookup.calls(), 1);
    assert_eq!(resolver.state.lock().cache.len(), 1);
    assert_idle(&resolver, &lookup);
}
async fn verify(futures: Vec<ResolveFuture>, ports: &[u16]) {
    for (future, &port) in futures.into_iter().zip(ports) {
        assert_eq!(
            future.await.unwrap(),
            native_addrs_with_port(&candidates(), port)
        );
    }
}
async fn subscribe(resolver: &CachingNativeResolver, ports: &[u16]) -> Vec<ResolveFuture> {
    let mut futures: Vec<_> = ports
        .iter()
        .map(|&port| resolver.resolve_location(&location(port)))
        .collect();
    for future in &mut futures {
        assert!(futures::poll!(future).is_pending());
    }
    futures
}
fn check_cache(resolver: &CachingNativeResolver) {
    {
        let state = resolver.state.lock();
        let cached = state.cache.peek(location(0).address()).unwrap();
        assert_eq!(cached.addrs.as_ref(), candidates());
    }
    // A new caller sees the cache even before subscribers consume the publication.
    let mut hit = ready_result(resolver.resolve_location(&location(8080))).unwrap();
    assert_eq!(hit, native_addrs_with_port(&candidates(), 8080));
    hit.clear();
}
pub(super) async fn unpolled() {
    let (resolver, lookup) = fixture(60);
    let unpolled = resolver.resolve_location(&location(80));
    assert_idle(&resolver, &lookup);
    complete_lookup(&resolver, &lookup, 443).await;
    assert_eq!(
        ready_result(unpolled).unwrap(),
        native_addrs_with_port(&candidates(), 80)
    );
    assert_eq!(lookup.calls(), 1);
    assert_idle(&resolver, &lookup);
}

pub(super) async fn reelect() {
    let (resolver, lookup) = fixture(60);
    let mut owner = resolver.resolve_location(&location(80));
    assert!(futures::poll!(&mut owner).is_pending());
    let ports: Vec<_> = (0..32).collect();
    let mut waiters = subscribe(&resolver, &ports).await;
    drop(owner);
    lookup.discard_cancelled();
    assert!(resolver.state.lock().inflight.is_empty());
    for waiter in &mut waiters {
        assert!(futures::poll!(waiter).is_pending());
    }
    assert_eq!(lookup.calls(), 2);
    assert_eq!(resolver.state.lock().inflight.len(), 1);
    lookup.reply(Ok(candidates()));
    verify(waiters, &ports).await;
    assert_idle(&resolver, &lookup);
}
struct WakeProbe {
    state: Arc<Mutex<NativeResolverState>>,
    wakes: AtomicUsize,
    locked_wakes: AtomicUsize,
}

impl futures::task::ArcWake for WakeProbe {
    fn wake_by_ref(probe: &Arc<Self>) {
        probe.wakes.fetch_add(1, Ordering::Relaxed);
        if probe.state.try_lock().is_none() {
            probe.locked_wakes.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) async fn wakes() {
    for cancel_owner in [false, true] {
        wake_case(cancel_owner).await;
    }
}
async fn wake_case(cancel_owner: bool) {
    let (resolver, lookup) = fixture(60);
    let mut owner = resolver.resolve_location(&location(80));
    assert!(futures::poll!(&mut owner).is_pending());
    let mut waiter = resolver.resolve_location(&location(443));
    let probe = watch(&resolver, &mut waiter);
    finish(owner, &lookup, cancel_owner);
    check_wakes(&probe, cancel_owner);
    if cancel_owner {
        assert!(futures::poll!(&mut waiter).is_pending());
        lookup.reply(Ok(candidates()));
    }
    assert_eq!(
        ready_result(waiter).unwrap(),
        native_addrs_with_port(&candidates(), 443)
    );
    assert_idle(&resolver, &lookup);
}
fn finish(owner: ResolveFuture, lookup: &FakeLookup, cancel_owner: bool) {
    if cancel_owner {
        drop(owner);
        lookup.discard_cancelled();
    } else {
        lookup.reply(Ok(candidates()));
        ready_result(owner).unwrap();
    }
}
fn watch(resolver: &CachingNativeResolver, waiter: &mut ResolveFuture) -> Arc<WakeProbe> {
    let probe = Arc::new(WakeProbe {
        state: resolver.state.clone(),
        wakes: AtomicUsize::new(0),
        locked_wakes: AtomicUsize::new(0),
    });
    let waker = futures::task::waker_ref(&probe);
    assert!(
        waiter
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    probe
}
fn check_wakes(probe: &WakeProbe, cancel_owner: bool) {
    assert!(probe.wakes.load(Ordering::Relaxed) > 0);
    assert_eq!(
        probe.locked_wakes.load(Ordering::Relaxed),
        0,
        "cancel_owner={cancel_owner}"
    );
}
#[derive(Debug, Default)]
struct RetryLookup(AtomicUsize);

impl Resolver for RetryLookup {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        let call = self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            if call == 0 {
                std::future::pending::<()>().await;
            }
            Ok(candidates())
        })
    }
}

pub(super) async fn concurrent() {
    let (resolver, lookup) = retry_fixture();
    let mut owner = resolver.resolve_location(&location(80));
    assert!(futures::poll!(&mut owner).is_pending());
    let (barrier, tasks) = subscribers(&resolver);
    tokio::time::timeout(Duration::from_secs(5), async {
        barrier.wait().await;
        assert_eq!(lookup.0.load(Ordering::Relaxed), 1);
        drop(owner);
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await
    .expect("subscribers failed to rendezvous or finish after cancellation");
    assert_eq!(lookup.0.load(Ordering::Relaxed), 2);
    assert!(resolver.state.lock().inflight.is_empty());
    check_permits(&resolver);
}
fn subscribers(
    resolver: &Arc<CachingNativeResolver>,
) -> (Arc<tokio::sync::Barrier>, Vec<tokio::task::JoinHandle<()>>) {
    let ports = 0..128;
    let barrier = Arc::new(tokio::sync::Barrier::new(ports.len() + 1));
    let mut tasks = Vec::new();
    for port in ports {
        let resolver = resolver.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let mut future = resolver.resolve_location(&location(port));
            assert!(futures::poll!(&mut future).is_pending());
            barrier.wait().await;
            assert_eq!(
                future.await.unwrap(),
                native_addrs_with_port(&candidates(), port)
            );
        }));
    }
    (barrier, tasks)
}
fn check_permits(resolver: &CachingNativeResolver) {
    assert_eq!(
        resolver.participants.available_permits(),
        CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS
    );
}
pub(super) async fn cancel() {
    let (resolver, lookup) = fixture(60);
    let (owner, waiter) = pair(&resolver).await;
    drop(waiter);
    check_owner(&resolver, &lookup);
    lookup.reply(Ok(candidates()));
    owner.await.unwrap();
    assert_idle(&resolver, &lookup);

    resolver.state.lock().cache.clear();
    let (owner, waiter) = pair(&resolver).await;
    drop(owner);
    drop(waiter);
    lookup.discard_cancelled();
    assert_idle(&resolver, &lookup);
    complete_lookup(&resolver, &lookup, 443).await;
    assert_eq!(lookup.calls(), 3);
    assert_idle(&resolver, &lookup);
}
async fn pair(resolver: &CachingNativeResolver) -> (ResolveFuture, ResolveFuture) {
    let mut owner = resolver.resolve_location(&location(80));
    let mut waiter = resolver.resolve_location(&location(443));
    assert!(futures::poll!(&mut owner).is_pending());
    assert!(futures::poll!(&mut waiter).is_pending());
    (owner, waiter)
}
fn check_owner(resolver: &CachingNativeResolver, lookup: &FakeLookup) {
    assert_eq!(
        resolver.participants.available_permits(),
        CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS - 1
    );
    assert_eq!(
        resolver
            .state
            .lock()
            .inflight
            .get(location(80).address())
            .unwrap()
            .receiver_count(),
        0
    );
    assert_eq!(lookup.active.load(Ordering::Relaxed), 1);
}
pub(super) async fn panic() {
    let (resolver, lookup) = fixture(60);
    let mut owner = resolver.resolve_location(&location(80));
    let mut waiter = resolver.resolve_location(&location(443));
    assert!(futures::poll!(&mut owner).is_pending());
    assert!(futures::poll!(&mut waiter).is_pending());
    drop(lookup.replies.lock().pop_front().unwrap());
    assert!(
        std::panic::AssertUnwindSafe(owner)
            .catch_unwind()
            .await
            .is_err()
    );
    assert!(resolver.state.lock().inflight.is_empty());
    assert!(futures::poll!(&mut waiter).is_pending());
    lookup.reply(Ok(candidates()));
    waiter.await.unwrap();
    assert_eq!(lookup.calls(), 2);
    assert_idle(&resolver, &lookup);
}

pub(super) async fn deadlines() {
    for owner_expires_first in [true, false] {
        deadline_case(owner_expires_first).await;
    }
}
async fn deadline_case(owner_expires_first: bool) {
    let (resolver, lookup) = fixture(60);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let (owner, waiter) = pair(&resolver).await;
    let (expires, mut survivor) = if owner_expires_first {
        (owner, waiter)
    } else {
        (waiter, owner)
    };
    assert!(tokio::time::timeout_at(deadline, expires).await.is_err());
    assert!(futures::poll!(&mut survivor).is_pending());
    if owner_expires_first {
        lookup.discard_cancelled();
    }
    assert_eq!(lookup.calls(), if owner_expires_first { 2 } else { 1 });
    lookup.reply(Ok(candidates()));
    survivor.await.unwrap();
    assert_idle(&resolver, &lookup);
}
pub(super) async fn timeout() {
    let (resolver, lookup) = fixture(60);
    let wrapper = TimeoutResolver::with_timeout(resolver, Duration::from_secs(1));
    assert_eq!(
        wrapper
            .resolve_location(&location(443))
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    lookup.discard_cancelled();
    assert_idle(&wrapper.inner, &lookup);
    complete_lookup(&wrapper.inner, &lookup, 443).await;
    assert_idle(&wrapper.inner, &lookup);
}

fn retry_fixture() -> (Arc<CachingNativeResolver>, Arc<RetryLookup>) {
    let lookup = Arc::new(RetryLookup::default());
    let mut resolver = CachingNativeResolver::new();
    resolver.lookup = lookup.clone();
    let resolver = Arc::new(resolver);
    (resolver, lookup)
}
