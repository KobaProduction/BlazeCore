use super::*;
use crate::resolver::{RefreshPolicy, RefreshingResolver, ResolverFactory};

#[derive(Debug)]
struct Stale;
impl Resolver for Stale {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        Box::pin(async { Err(io::ErrorKind::ConnectionReset.into()) })
    }
}
pub(super) async fn exercise() {
    let builds = Arc::new(AtomicUsize::new(0));
    let fallback = Arc::new(Fallback::default());
    let resolver = resolver(factory(&builds, &fallback)).await;
    for generation in [1, 2] {
        mapped(&resolver).await;
        assert_eq!(builds.load(Ordering::SeqCst), generation);
        assert_eq!(fallback.lookups.load(Ordering::SeqCst), generation - 1);
        assert_eq!(fallback.exchanges.load(Ordering::SeqCst), 0);
        assert_eq!(fallback.deadlines.load(Ordering::SeqCst), 0);
        if generation == 1 {
            resolver
                .resolve_location(&NetLocation::from_str("other.test:443", None).unwrap())
                .await
                .unwrap();
        }
    }
}
fn factory(builds: &Arc<AtomicUsize>, fallback: &Arc<Fallback>) -> ResolverFactory {
    let builds = builds.clone();
    let fallback = fallback.clone();
    Arc::new(move || {
        let resolver: Arc<dyn Resolver> = if builds.fetch_add(1, Ordering::SeqCst) == 0 {
            Arc::new(Stale)
        } else {
            fallback.clone()
        };
        Box::pin(async move { Ok(resolver) })
    })
}
async fn resolver(factory: ResolverFactory) -> Arc<dyn Resolver> {
    let backend = RefreshingResolver::new(
        factory,
        RefreshPolicy {
            max_idle: Duration::from_secs(60),
            retry_once_after_refresh: true,
        },
        "hosts-test".into(),
    )
    .await
    .unwrap();
    HostsResolver::wrap(
        Arc::new(hosts(r#"{"proxy.test": "192.0.2.1"}"#)),
        Arc::new(backend),
    )
}
async fn mapped(resolver: &Arc<dyn Resolver>) {
    assert_eq!(
        resolver
            .resolve_location(&NetLocation::from_str("proxy.test:443", None).unwrap())
            .await
            .unwrap(),
        vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
    );
    let query = request("proxy.test", RecordType::AAAA).to_vec().unwrap();
    for reply in [
        resolver.exchange(query.clone()).await.unwrap(),
        resolver
            .exchange_with_deadline(query, tokio::time::Instant::now())
            .await
            .unwrap(),
    ] {
        assert!(Message::from_vec(&reply).unwrap().answers.is_empty());
    }
}
