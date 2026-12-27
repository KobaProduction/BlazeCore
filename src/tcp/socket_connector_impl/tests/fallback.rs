use super::*;
fn addresses(count: u16) -> Vec<SocketAddr> {
    (1..=count)
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        .collect()
}

#[derive(Default)]
struct Attempts {
    active: AtomicUsize,
    peak: AtomicUsize,
    starts: parking_lot::Mutex<Vec<(SocketAddr, Instant)>>,
}

struct ActiveAttempt(Arc<Attempts>);

impl Attempts {
    fn start(self: &Arc<Self>, address: SocketAddr) -> ActiveAttempt {
        let active = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(active, Ordering::Relaxed);
        self.starts.lock().push((address, Instant::now()));
        ActiveAttempt(self.clone())
    }
}

impl Drop for ActiveAttempt {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[test]
fn address_interleaving_preserves_resolver_family_preference() {
    let v4 = addresses(3);
    let v6: Vec<SocketAddr> = ["[::1]:1", "[::1]:2"].map(|s| s.parse().unwrap()).to_vec();
    assert_eq!(
        interleave_tcp_addresses(vec![v4[0], v4[1], v6[0], v6[1], v4[2]]),
        vec![v4[0], v6[0], v4[1], v6[1], v4[2]]
    );
    assert_eq!(
        interleave_tcp_addresses(vec![v6[0], v6[1], v4[0], v4[1]]),
        vec![v6[0], v4[0], v6[1], v4[1]]
    );
    assert_eq!(interleave_tcp_addresses(v4.clone()), v4);
    assert!(interleave_tcp_addresses(vec![]).is_empty());
}

async fn slow_primary(address: SocketAddr, _guard: ActiveAttempt) -> io::Result<SocketAddr> {
    if address.port() != 1 {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(Duration::from_millis(750)).await;
    Ok(address)
}
#[tokio::test(start_paused = true)]
async fn stagger_keeps_slow_viable_attempts_and_cancels_losers() {
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates(addresses(3), |address| {
        Ok(slow_primary(address, attempts.start(address)))
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 1);
    assert_eq!(start.elapsed(), Duration::from_millis(750));
    let starts = attempts.starts.lock();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1].1 - starts[0].1, TCP_FALLBACK_DELAY);
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn attempt_timeout_reaches_later_candidates_without_exceeding_the_cap() {
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates(addresses(4), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            if address.port() < 3 {
                std::future::pending::<()>().await;
            }
            Ok(address)
        })
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 3);
    assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT);
    assert_eq!(attempts.starts.lock().len(), 3);
    assert_eq!(attempts.peak.load(Ordering::Relaxed), MAX_TCP_ATTEMPTS);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn failures_advance_immediately_and_singletons_keep_their_deadline() {
    let start = Instant::now();
    let error = connect_tcp_candidates(addresses(3), |address| {
        Ok(async move { Err::<(), _>(std::io::Error::other(address.to_string())) })
    })
    .await
    .unwrap_err();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(error.to_string(), "127.0.0.1:3");
    connect_tcp_candidates(addresses(1), |_| {
        Ok(async {
            tokio::time::sleep(TCP_ATTEMPT_TIMEOUT * 2).await;
            Ok(())
        })
    })
    .await
    .unwrap();
    assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT * 2);
}

#[tokio::test(start_paused = true)]
async fn outer_cancellation_drops_every_pending_socket() {
    let attempts = Arc::new(Attempts::default());
    let mut connect = Box::pin(connect_tcp_candidates(addresses(4), |address| {
        Ok(attempts.start(address).stall())
    }));
    assert!(futures::poll!(&mut connect).is_pending());
    tokio::time::advance(TCP_FALLBACK_DELAY).await;
    assert!(futures::poll!(&mut connect).is_pending());
    assert_eq!(attempts.active.load(Ordering::Relaxed), 2);
    drop(connect);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

async fn fail_first(address: SocketAddr, _guard: ActiveAttempt) -> io::Result<SocketAddr> {
    match address.port() {
        1 => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Err(std::io::ErrorKind::ConnectionRefused.into())
        }
        2 => std::future::pending().await,
        _ => Ok(address),
    }
}
#[tokio::test(start_paused = true)]
async fn bounded_fallback_recycles_the_fork_when_the_primary_fails() {
    let budget = tokio::sync::Semaphore::new(1);
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates_bounded(addresses(3), Some(&budget), |address| {
        Ok(fail_first(address, attempts.start(address)))
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 3);
    assert_eq!(start.elapsed(), Duration::from_millis(300));
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 1);
}

async fn refused(address: SocketAddr, _guard: ActiveAttempt) -> io::Result<SocketAddr> {
    if address.port() == 1 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        return Err(std::io::ErrorKind::ConnectionRefused.into());
    }
    Ok(address)
}
#[tokio::test(start_paused = true)]
async fn bounded_fallback_keeps_primary_progress_while_waiting_for_capacity() {
    let budget = tokio::sync::Semaphore::new(1);
    let held = budget.acquire().await.unwrap();
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates_bounded(addresses(2), Some(&budget), |address| {
        Ok(refused(address, attempts.start(address)))
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 2);
    assert_eq!(start.elapsed(), Duration::from_millis(300));
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 1);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 0);
    drop(held);
    check_waiting_cancellation(&budget, &attempts).await;
}
async fn check_waiting_cancellation(budget: &tokio::sync::Semaphore, attempts: &Arc<Attempts>) {
    let mut connect = Box::pin(connect_tcp_candidates_bounded(
        addresses(2),
        Some(budget),
        |address| Ok(attempts.start(address).stall()),
    ));
    let held = budget.acquire().await.unwrap();
    assert!(futures::poll!(&mut connect).is_pending());
    tokio::time::advance(TCP_FALLBACK_DELAY).await;
    assert!(futures::poll!(&mut connect).is_pending());
    assert_eq!(attempts.active.load(Ordering::Relaxed), 1);
    drop(connect);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    drop(held);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn socket_creation_failure_does_not_bypass_protection_or_binding() {
    let attempts = Arc::new(Attempts::default());
    let error = connect_tcp_candidates(addresses(3), |address| {
        if address.port() == 2 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        Ok(attempts.start(address).stall())
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(attempts.starts.lock().len(), 1);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[derive(Debug)]
struct NoDns;
impl Resolver for NoDns {
    fn resolve_location(
        &self,
        _: &NetLocation,
    ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        panic!("a policy-pinned target must not resolve again")
    }
}
#[tokio::test]
async fn pinned_tcp_target_bypasses_dns() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let target = ResolvedLocation::with_resolved(
        NetLocation::from_str("unknown.invalid:443", None).unwrap(),
        address,
    );
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let mut stream = SocketConnectorImpl::new_tcp(None, true)
        .connect(&resolver, &target)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    stream.write_all(b"pinned").await.unwrap();
    let mut data = [0; 6];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"pinned");
}

impl ActiveAttempt {
    async fn stall(self) -> io::Result<()> {
        std::future::pending().await
    }
}
