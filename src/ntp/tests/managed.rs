use super::*;
#[derive(Debug)]
struct Unavailable;
impl crate::resolver::Resolver for Unavailable {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Err(io::Error::other("test bootstrap unavailable")) })
    }
}
pub(super) async fn no_fallback() {
    const CHILD: &str = "BLAZECORE_NTP_BOOTSTRAP_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::ntp_managed_resolution_failure_does_not_fall_back_to_native",
            CHILD,
            "1",
        );
        return;
    }
    check_unavailable().await;
}
async fn check_unavailable() {
    let server = FakeServer::new(Reply::Offset(600)).await;
    let mut config = server.config();
    config.server = crate::address::NetLocation::from_str(
        &format!("localhost:{}", server.address.port()),
        None,
    )
    .unwrap();
    let bootstrap: Arc<dyn crate::resolver::Resolver> = Arc::new(Unavailable);
    let network = managed_network(&bootstrap, Vec::new());
    let error = super::super::query(&config, &network).await.unwrap_err();
    assert!(
        error.to_string().contains("test bootstrap unavailable"),
        "{error}"
    );
    assert_eq!(server.requests(), 0);
}
#[derive(Debug)]
struct PendingResolver {
    calls: AtomicUsize,
    cancelled: Arc<AtomicBool>,
}
struct Cancelled(Arc<AtomicBool>);
impl Drop for Cancelled {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
impl crate::resolver::Resolver for PendingResolver {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> crate::resolver::ResolveFuture {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let cancelled = Cancelled(self.cancelled.clone());
        Box::pin(async move {
            let _cancelled = cancelled;
            std::future::pending().await
        })
    }
}
pub(super) async fn deadline() {
    const CHILD: &str = "BLAZECORE_NTP_DNS_DEADLINE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::ntp_deadline_cancels_pending_dns_resolution",
            CHILD,
            "1",
        );
        return;
    }
    check_cancelled().await;
}
async fn check_cancelled() {
    let resolver = Arc::new(PendingResolver {
        calls: AtomicUsize::new(0),
        cancelled: Arc::new(AtomicBool::new(false)),
    });
    let bootstrap: Arc<dyn crate::resolver::Resolver> = resolver.clone();
    let network = managed_network(&bootstrap, Vec::new());
    check_deadline(&network).await;
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    assert!(resolver.cancelled.load(Ordering::Relaxed));
}
async fn check_deadline(network: &NtpNetwork) {
    let config = NtpConfig {
        server: crate::address::NetLocation::from_str("localhost:123", None).unwrap(),
        interval_secs: 60,
        timeout_secs: 1,
    };
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        super::super::query(&config, network),
    )
    .await
    .expect("DNS resolution escaped the synchronization deadline");
    assert!(
        matches!(result, Err(QueryError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!((Duration::from_secs(1)..=Duration::from_millis(1005)).contains(&started.elapsed()));
}
#[derive(Debug)]
struct Resolved(SocketAddr);
impl crate::resolver::Resolver for Resolved {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(std::future::ready(Ok(vec![self.0])))
    }
}
pub(super) async fn subnet() {
    const CHILD: &str = "BLAZECORE_NTP_TUN_GUARD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::ntp_resolved_tun_subnet_is_rejected_before_socket_creation",
            CHILD,
            "1",
        );
        return;
    }
    check_subnet().await;
}
async fn check_subnet() {
    let server = FakeServer::new(Reply::Offset(600)).await;
    let mut config = server.config();
    config.server = crate::address::NetLocation::from_str("ntp.invalid:123", None).unwrap();
    let bootstrap: Arc<dyn crate::resolver::Resolver> = Arc::new(Resolved(server.address));
    let network = managed_network(&bootstrap, vec!["127.0.0.0/8".parse().unwrap()]);
    let error = super::super::query(&config, &network).await.unwrap_err();
    assert!(error.to_string().contains("managed TUN subnet"), "{error}");
    assert_eq!(server.requests(), 0);
    #[cfg(feature = "ffi")]
    check_unrelated(&server, &config, bootstrap).await;
}
#[cfg(feature = "ffi")]
async fn check_unrelated(
    server: &FakeServer,
    config: &NtpConfig,
    bootstrap: Arc<dyn crate::resolver::Resolver>,
) {
    let protected = Arc::new(AtomicUsize::new(0));
    let calls = protected.clone();
    let unrelated = NtpNetwork {
        resolver: bootstrap,
        egress: EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }))),
    };
    super::super::query(config, &unrelated).await.unwrap();
    assert_eq!(server.requests(), 1);
    assert_eq!(protected.load(Ordering::Relaxed), 1);
}
