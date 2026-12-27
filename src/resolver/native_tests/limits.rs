use super::*;
pub(super) async fn participants() {
    for same_host in [true, false] {
        participant_case(same_host).await;
    }
}
async fn participant_case(same_host: bool) {
    let (resolver, lookup) = fixture(60);
    let futures = fill(&resolver, same_host).await;
    let expected = expected_lookups(same_host);
    assert_eq!(resolver.participants.available_permits(), 0);
    assert_eq!(resolver.state.lock().inflight.len(), expected);
    assert_eq!(lookup.calls(), expected);
    overflow(&resolver, &lookup, expected).await;
    drop(futures);
    for _ in 0..expected {
        lookup.discard_cancelled();
    }
    assert_idle(&resolver, &lookup);
    resolver.state.lock().cache.clear();
    complete_lookup(&resolver, &lookup, 443).await;
    assert_idle(&resolver, &lookup);
}
async fn fill(resolver: &CachingNativeResolver, same_host: bool) -> Vec<ResolveFuture> {
    let mut futures = Vec::new();
    for index in 0..CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS {
        let target = if same_host {
            location(index as u16)
        } else {
            NetLocation::new(Address::Hostname(format!("{index}.test")), 443)
        };
        let mut future = resolver.resolve_location(&target);
        assert!(futures::poll!(&mut future).is_pending());
        futures.push(future);
    }
    futures
}
async fn overflow(resolver: &CachingNativeResolver, lookup: &FakeLookup, expected: usize) {
    let mut overflow = resolver.resolve_location(&location(8443));
    assert!(futures::poll!(&mut overflow).is_pending());
    assert_eq!(lookup.calls(), expected + 1);
    assert_eq!(resolver.state.lock().inflight.len(), expected);
    reply(lookup);
    assert_eq!(
        overflow.await.unwrap(),
        native_addrs_with_port(&candidates(), 8443)
    );
    // Overflow completion must not remove another caller's flight.
    assert_eq!(resolver.state.lock().inflight.len(), expected);
    assert_eq!(
        ready_result(resolver.resolve_location(&location(80))).unwrap(),
        native_addrs_with_port(&candidates(), 80)
    );
    assert_eq!(resolver.participants.available_permits(), 0);
}
fn reply(lookup: &FakeLookup) {
    lookup
        .replies
        .lock()
        .pop_back()
        .unwrap()
        .send(Ok(candidates()))
        .unwrap();
}
pub(super) async fn publication() {
    let (resolver, lookup) = fixture(60);
    let mut callers = fill(&resolver, true).await;
    cancel_overflow(&resolver, &lookup).await;
    publish(&resolver, &lookup, &mut callers);
    let waiter = callers.remove(0);
    assert_eq!(
        ready_result(waiter).unwrap(),
        native_addrs_with_port(&candidates(), 1)
    );
    assert_eq!(resolver.participants.available_permits(), 2);
    drop(callers);
    assert_idle(&resolver, &lookup);
    assert_eq!(lookup.calls(), 2);
    resolver.state.lock().cache.clear();
    complete_lookup(&resolver, &lookup, 443).await;
    assert_idle(&resolver, &lookup);
}
async fn cancel_overflow(resolver: &CachingNativeResolver, lookup: &FakeLookup) {
    assert_eq!(resolver.participants.available_permits(), 0);
    let mut overflow = resolver.resolve_location(&location(8443));
    assert!(futures::poll!(&mut overflow).is_pending());
    assert_eq!(lookup.calls(), 2);
    drop(overflow);
    assert!(lookup.replies.lock().pop_back().unwrap().is_closed());
    assert_eq!(lookup.active.load(Ordering::Relaxed), 1);
    assert_eq!(resolver.state.lock().inflight.len(), 1);
    assert_eq!(resolver.participants.available_permits(), 0);
}
fn publish(
    resolver: &CachingNativeResolver,
    lookup: &FakeLookup,
    callers: &mut Vec<ResolveFuture>,
) {
    lookup.reply(Ok(candidates()));
    let owner = callers.remove(0);
    assert_eq!(ready_result(owner).unwrap(), candidates());
    assert!(resolver.state.lock().inflight.is_empty());
    assert_eq!(resolver.participants.available_permits(), 1);
    assert_eq!(lookup.active.load(Ordering::Relaxed), 0);
    assert_eq!(
        ready_result(resolver.resolve_location(&location(443))).unwrap(),
        native_addrs_with_port(&candidates(), 443)
    );
    assert_eq!(resolver.participants.available_permits(), 1);
}
pub(super) async fn numeric() {
    let resolver = CachingNativeResolver::new();
    literal(&resolver).await;
    for host in ["0.0.0.0", "::"] {
        let target = NetLocation::new(crate::address::parse_address(host).unwrap(), 80);
        assert_eq!(
            resolver.resolve_location(&target).await.unwrap_err().kind(),
            std::io::ErrorKind::Other
        );
    }
    assert!(resolver.state.lock().inflight.is_empty());
    assert_eq!(
        resolver.participants.available_permits(),
        CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS
    );
}
async fn literal(resolver: &CachingNativeResolver) {
    for host in ["127.0.0.1", "::1"] {
        for port in [0, 80, u16::MAX] {
            let address = crate::address::parse_address(host).unwrap();
            let target = NetLocation::new(address, port);
            assert_eq!(
                resolver.resolve_location(&target).await.unwrap(),
                vec![target.to_socket_addr_nonblocking().unwrap()]
            );
        }
    }
}
const CONCURRENCY: usize = 512;
const ROUNDS: usize = 100;
const HITS: usize = 100_000;
pub(super) async fn benchmark() {
    let (resolver, lookup) = fixture(60);
    let miss_elapsed = misses(&resolver, &lookup).await;
    assert_eq!(lookup.calls(), ROUNDS);
    let hit_elapsed = hits(&resolver).await;
    assert_eq!(lookup.calls(), ROUNDS);
    assert_idle(&resolver, &lookup);
    println!(
        "native-cache fixture: concurrency={CONCURRENCY}, rounds={ROUNDS}, cold_callers={}, lookup_calls={}, miss_elapsed_us={}, hits={HITS}, hit_elapsed_us={}, ns_per_hit={}",
        CONCURRENCY * ROUNDS,
        lookup.calls(),
        miss_elapsed.as_micros(),
        hit_elapsed.as_micros(),
        hit_elapsed.as_nanos() / HITS as u128
    );
}
async fn misses(resolver: &CachingNativeResolver, lookup: &FakeLookup) -> Duration {
    let started = Instant::now();
    for _ in 0..ROUNDS {
        resolver.state.lock().cache.clear();
        let mut futures: Vec<_> = (0..CONCURRENCY)
            .map(|port| resolver.resolve_location(&location(port as u16)))
            .collect();
        for future in &mut futures {
            assert!(futures::poll!(future).is_pending());
        }
        lookup.reply(Ok(candidates()));
        for future in futures {
            std::hint::black_box(future.await.unwrap());
        }
    }
    started.elapsed()
}
async fn hits(resolver: &CachingNativeResolver) -> Duration {
    let target = location(443);
    let started = Instant::now();
    for _ in 0..HITS {
        std::hint::black_box(
            resolver
                .resolve_location(std::hint::black_box(&target))
                .await
                .unwrap(),
        );
    }
    started.elapsed()
}

fn expected_lookups(same_host: bool) -> usize {
    if same_host {
        1
    } else {
        CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS
    }
}
