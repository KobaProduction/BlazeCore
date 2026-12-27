use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::oneshot;

type LookupReply = std::io::Result<Vec<SocketAddr>>;

#[derive(Debug, Default)]
struct FakeLookup {
    calls: Mutex<Vec<NetLocation>>,
    replies: Mutex<VecDeque<oneshot::Sender<LookupReply>>>,
    active: Arc<AtomicUsize>,
}

struct ActiveLookup(Arc<AtomicUsize>);

impl Drop for ActiveLookup {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Resolver for FakeLookup {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.calls.lock().push(location.clone());
        self.active.fetch_add(1, Ordering::Relaxed);
        let active = ActiveLookup(self.active.clone());
        let (sender, receiver) = oneshot::channel();
        self.replies.lock().push_back(sender);
        Box::pin(async move {
            let _active = active;
            receiver.await.expect("fake lookup sender dropped")
        })
    }
}

impl FakeLookup {
    fn reply(&self, result: LookupReply) {
        self.replies
            .lock()
            .pop_front()
            .unwrap()
            .send(result)
            .unwrap();
    }

    fn calls(&self) -> usize {
        self.calls.lock().len()
    }

    fn discard_cancelled(&self) {
        assert!(self.replies.lock().pop_front().unwrap().is_closed());
    }
}

fn fixture(max_age_secs: u64) -> (CachingNativeResolver, Arc<FakeLookup>) {
    let lookup = Arc::new(FakeLookup::default());
    let resolver = CachingNativeResolver::with_lookup(lookup.clone(), max_age_secs);
    (resolver, lookup)
}

fn location(port: u16) -> NetLocation {
    NetLocation::new(Address::Hostname("example.test".into()), port)
}

fn candidates() -> Vec<SocketAddr> {
    vec![
        "[2001:db8::1]:0".parse().unwrap(),
        "192.0.2.1:0".parse().unwrap(),
        SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            0,
            123,
            4,
        )),
        "192.0.2.1:0".parse().unwrap(),
        "[2001:db8::2]:0".parse().unwrap(),
    ]
}

fn assert_idle(resolver: &CachingNativeResolver, lookup: &FakeLookup) {
    assert!(resolver.state.lock().inflight.is_empty());
    assert_eq!(
        resolver.participants.available_permits(),
        CACHING_NATIVE_RESOLVER_MAX_PARTICIPANTS
    );
    assert_eq!(lookup.active.load(Ordering::Relaxed), 0);
}

fn ready_result(future: ResolveFuture) -> LookupReply {
    future.now_or_never().expect("lookup unexpectedly pending")
}

async fn complete_lookup(resolver: &CachingNativeResolver, lookup: &FakeLookup, port: u16) {
    let mut future = resolver.resolve_location(&location(port));
    assert!(futures::poll!(&mut future).is_pending());
    lookup.reply(Ok(candidates()));
    assert_eq!(
        future.await.unwrap(),
        native_addrs_with_port(&candidates(), port)
    );
}

mod cache;
mod coalescing;
mod limits;
#[tokio::test]
async fn cold_misses_coalesce_across_ports_and_preserve_complete_candidates() {
    coalescing::cold().await;
}

#[tokio::test]
async fn unpolled_miss_rechecks_cache_and_allocates_no_inflight_state() {
    coalescing::unpolled().await;
}

#[tokio::test]
async fn publisher_cancellation_reelects_exactly_one_subscriber() {
    coalescing::reelect().await;
}

#[tokio::test]
async fn publication_and_cancellation_wake_subscribers_outside_resolver_lock() {
    coalescing::wakes().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_subscribers_wake_after_publisher_cancellation() {
    coalescing::concurrent().await;
}

#[tokio::test]
async fn waiter_cancellation_and_all_callers_cancelling_release_state() {
    coalescing::cancel().await;
}

#[tokio::test]
async fn publisher_panic_closes_flight_and_allows_retry() {
    coalescing::panic().await;
}

#[tokio::test(start_paused = true)]
async fn caller_deadlines_cancel_only_their_own_participation() {
    coalescing::deadlines().await;
}

#[tokio::test(start_paused = true)]
async fn timeout_wrapper_releases_owner_and_permit_before_subsequent_retry() {
    coalescing::timeout().await;
}

#[tokio::test]
async fn failures_share_errno_kind_and_message_without_negative_caching() {
    cache::errors().await;
}

#[tokio::test(start_paused = true)]
async fn result_age_starts_at_completion_and_hits_do_not_extend_it() {
    cache::age().await;
}

#[tokio::test(start_paused = true)]
async fn zero_result_age_disables_reuse_but_coalesces_misses() {
    cache::disabled().await;
}

#[tokio::test(start_paused = true)]
async fn zero_result_age_does_not_read_or_replace_seeded_cache_entries() {
    cache::seeded().await;
}

#[tokio::test(start_paused = true)]
async fn expired_answers_are_not_served_when_refresh_fails() {
    cache::expired().await;
}

#[tokio::test]
async fn zero_result_age_overflow_completion_does_not_cache() {
    cache::overflow().await;
}

#[tokio::test]
async fn cache_evicts_least_recent_host_and_keeps_exact_host_identity() {
    cache::eviction().await;
}

#[test]
fn default_cache_capacity_is_bounded() {
    cache::capacity();
}

#[tokio::test]
async fn participants_and_inflight_are_bounded_without_new_overload_errors() {
    limits::participants().await;
}

#[tokio::test]
async fn overflow_cancellation_preserves_flight_and_publication_retains_waiter_permits() {
    limits::publication().await;
}

#[tokio::test]
async fn numeric_literals_preserve_native_filtering_and_ports() {
    limits::numeric().await;
}

#[tokio::test]
#[ignore = "manual native-cache microbenchmark; run alone in release mode"]
async fn benchmark_native_cache_hits_and_cold_miss_suppression() {
    limits::benchmark().await;
}
