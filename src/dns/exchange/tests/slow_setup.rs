use super::*;
use crate::resolver::{
    DnsExchangeFuture, RefreshPolicy, RefreshingResolver, ResolveFuture, Resolver, ResolverFactory,
};
use std::sync::atomic::{AtomicUsize, Ordering};
#[derive(Debug)]
struct RawResolver(Arc<RawDnsExchange>);
impl Resolver for RawResolver {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> ResolveFuture {
        unreachable!()
    }
    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        let raw = self.0.clone();
        Box::pin(async move { raw.exchange(request).await })
    }
}
use std::net::SocketAddr;
use tokio::net::UdpSocket;
enum Mode {
    Refresh,
    Concurrent,
    Bind,
}
pub(super) async fn refresh() {
    assert_slow_setup_survives(Mode::Refresh).await;
}

pub(super) async fn concurrent() {
    assert_slow_setup_survives(Mode::Concurrent).await;
}

pub(super) async fn bind() {
    assert_slow_setup_survives(Mode::Bind).await;
}
async fn assert_slow_setup_survives(mode: Mode) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let mut address = listener.local_addr().unwrap();
    address.set_ip("127.0.0.1".parse().unwrap());
    let mut raw = delayed(address).await;
    let silent = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    attach(&mut raw, &silent, address, matches!(mode, Mode::Bind));
    let concurrent = matches!(mode, Mode::Concurrent);
    let server = tokio::spawn(serve(listener, concurrent));
    let builds = Arc::new(AtomicUsize::new(0));
    let resolver = refreshing(raw, &builds).await;
    requests(&resolver, &silent, concurrent).await;
    assert_eq!(builds.load(Ordering::SeqCst), 1);
    server.await.unwrap();
}
async fn serve(listener: tokio::net::TcpListener, concurrent: bool) {
    let (mut stream, _) = listener.accept().await.unwrap();
    for _ in 0..3 + usize::from(concurrent) {
        let answer = read_tcp(&mut stream).await.into_response();
        write_tcp(&mut stream, answer).await;
    }
}
async fn delayed(address: SocketAddr) -> RawDnsExchange {
    let mut raw = exchange(address, true);
    raw.context.options.timeout = Duration::from_millis(300);
    raw.context.options.num_concurrent_reqs = 1;
    let future = raw
        .provider
        .new_connection(address.ip(), &raw.upstreams[0].config, &raw.context)
        .unwrap();
    *raw.upstreams[0].connection.lock().await = Some(connection_setup(
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            future.await
        }),
        tokio::time::Instant::now() + Duration::from_millis(300),
    ));
    raw
}
fn attach(raw: &mut RawDnsExchange, silent: &UdpSocket, address: SocketAddr, fail_last: bool) {
    for index in 0..2 {
        let mut config = ConnectionConfig::udp();
        config.port = silent.local_addr().unwrap().port();
        if fail_last && index == 1 {
            config.bind_addr = Some(silent.local_addr().unwrap());
        }
        raw.upstreams.push(Upstream {
            server_index: raw.upstreams.len(),
            ip: address.ip(),
            config,
            connection: Mutex::new(None),
        });
    }
}
async fn refreshing(raw: RawDnsExchange, builds: &Arc<AtomicUsize>) -> RefreshingResolver {
    let factory = resolver_factory(raw, builds);
    RefreshingResolver::new(
        factory,
        RefreshPolicy {
            max_idle: Duration::from_secs(60),
            retry_once_after_refresh: true,
        },
        "slow multi-upstream setup".into(),
    )
    .await
    .unwrap()
}
async fn repeat(resolver: &RefreshingResolver) {
    for _ in 0..3 {
        resolver
            .exchange(request().to_vec().unwrap())
            .await
            .unwrap();
    }
}
async fn requests(resolver: &RefreshingResolver, silent: &UdpSocket, concurrent: bool) {
    let requests = repeat(resolver);
    if concurrent {
        let second = async {
            // Wait until the first query has canceled its TCP setup wait.
            silent.recv_from(&mut [0; 2048]).await.unwrap();
            resolver
                .exchange(request().to_vec().unwrap())
                .await
                .unwrap();
        };
        tokio::join!(requests, second);
    } else {
        requests.await;
    }
}

fn resolver_factory(raw: RawDnsExchange, builds: &Arc<AtomicUsize>) -> ResolverFactory {
    let raw = Arc::new(raw);
    let builds = builds.clone();
    Arc::new(move || {
        builds.fetch_add(1, Ordering::SeqCst);
        let resolver: Arc<dyn Resolver> = Arc::new(RawResolver(raw.clone()));
        Box::pin(async { Ok(resolver) })
    })
}
