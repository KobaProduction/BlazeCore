use super::*;
use crate::resolver::{RefreshPolicy, RefreshingResolver, ResolverFactory};
use hickory_resolver::proto::{op::ResponseCode, rr::rdata};
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
fn direct(resources: &Arc<ResourceScope>) -> Route {
    let bootstrap: Arc<dyn BlazeCoreResolver> = Arc::new(crate::resolver::NativeResolver::new());
    let chain = Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
        bootstrap.clone(),
        resources,
    ));
    Route::new(chain, bootstrap)
}
#[tokio::test]
async fn network_change_replaces_dns_transport_and_cache_once() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = local(&resources);
    let initial = resolver.current_transports().unwrap();
    assert!(Arc::ptr_eq(
        &initial,
        &resolver.current_transports().unwrap()
    ));

    resources.network_revision().monitor_started();
    resources.network_revision().advance();
    let refreshed = resolver.current_transports().unwrap();
    assert!(!Arc::ptr_eq(&initial, &refreshed));
    assert!(Arc::ptr_eq(
        &refreshed,
        &resolver.current_transports().unwrap()
    ));
}
fn local(resources: &Arc<ResourceScope>) -> HickoryResolver {
    let route = direct(resources);
    HickoryResolver::tcp(
        "127.0.0.1:53".parse().unwrap(),
        route.chain,
        route.bootstrap,
        HickoryResolverOptions::default(),
        resources,
    )
    .unwrap()
}
async fn dot_response_after_unsolicited_burst(raw: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for unsolicited in [0, 99, 100] {
        burst(&resources, raw, unsolicited).await;
    }
}
fn tls() -> (tokio_rustls::TlsAcceptor, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    (acceptor, roots)
}
fn options() -> HickoryResolverOptions {
    HickoryResolverOptions {
        ip_strategy: IpStrategy::Ipv4Only,
        request_timeout: Some(Duration::from_secs(1)),
        connect_timeout: Duration::from_secs(1),
        attempts: 0,
        ..Default::default()
    }
}
async fn burst(resources: &Arc<ResourceScope>, raw: bool, unsolicited: usize) {
    let (acceptor, roots) = tls();
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let resolver = tls_resolver(roots, address, resources);
    check_transport(&resolver);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve(
        listener,
        acceptor,
        unsolicited,
        stopped,
    )));
    let result = lookup(&resolver, raw).await;
    result.unwrap_or_else(|error| panic!("raw={raw}, unsolicited={unsolicited}: {error}"));
    stop.send(()).unwrap();
    server.await.unwrap();
}
fn tls_resolver(
    roots: rustls::RootCertStore,
    address: SocketAddr,
    resources: &Arc<ResourceScope>,
) -> HickoryResolver {
    crate::rustls_config_util::with_test_roots(roots, || {
        HickoryResolver::tls(
            address,
            "localhost".into(),
            direct(resources),
            options(),
            resources,
        )
        .unwrap()
    })
}
async fn lookup(resolver: &HickoryResolver, raw: bool) -> std::io::Result<()> {
    if raw {
        exchange(resolver).await
    } else {
        resolver
            .resolve_location(&NetLocation::from_str("burst.test.:443", None).unwrap())
            .await
            .map(|addresses| {
                assert_eq!(addresses, ["192.0.2.42:443".parse::<SocketAddr>().unwrap()]);
            })
    }
}
fn check_transport(resolver: &HickoryResolver) {
    assert_eq!(
        resolver
            .current_transports()
            .unwrap()
            .inner
            .options()
            .max_active_requests,
        32
    );
}
async fn exchange(resolver: &HickoryResolver) -> std::io::Result<()> {
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("burst.test.").unwrap(),
        RecordType::A,
    ));
    resolver
        .exchange(request.to_vec().unwrap())
        .await
        .map(|bytes| {
            let answer = Message::from_vec(&bytes).unwrap();
            assert_eq!(answer.answers[0].data, RData::A(A::new(192, 0, 2, 42)));
        })
}
async fn serve(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    unsolicited: usize,
    stopped: tokio::sync::oneshot::Receiver<()>,
) {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut stream = acceptor.accept(tcp).await.unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    let batch = batch(&bytes, unsolicited);
    // One TLS write leaves the real answer buffered without another network wakeup.
    stream.write_all(&batch).await.unwrap();
    stream.flush().await.unwrap();
    let _ = stopped.await;
}
fn batch(bytes: &[u8], unsolicited: usize) -> Vec<u8> {
    let mut answer = Message::from_vec(bytes).unwrap().into_response();
    answer.add_answer(Record::from_rdata(
        answer.queries[0].name.clone(),
        60,
        RData::A(A::new(192, 0, 2, 42)),
    ));
    let mut unrelated = answer.clone();
    unrelated.metadata.id ^= 1;
    let unrelated = unrelated.to_vec().unwrap();
    let answer = answer.to_vec().unwrap();
    let mut batch = Vec::new();
    for _ in 0..unsolicited {
        batch.extend_from_slice(&(unrelated.len() as u16).to_be_bytes());
        batch.extend_from_slice(&unrelated);
    }
    batch.extend_from_slice(&(answer.len() as u16).to_be_bytes());
    batch.extend_from_slice(&answer);
    batch
}
#[tokio::test]
async fn dot_hostname_lookup_drains_unsolicited_burst() {
    tokio::time::timeout(
        Duration::from_secs(10),
        dot_response_after_unsolicited_burst(false),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn dot_raw_exchange_drains_unsolicited_burst() {
    tokio::time::timeout(
        Duration::from_secs(10),
        dot_response_after_unsolicited_burst(true),
    )
    .await
    .unwrap();
}

#[derive(Clone, Copy)]
enum Failure {
    Timeout,
    NoConnections,
    NxDomain,
}

#[tokio::test]
async fn hostname_lookup_refreshes_only_transport_failures() {
    let location = NetLocation::from_str("recovery.example.:443", None).unwrap();
    let expected_addresses: [SocketAddr; 1] = ["198.51.100.7:443".parse().unwrap()];

    for failure in [Failure::Timeout, Failure::NoConnections, Failure::NxDomain] {
        recovery(failure, &location, expected_addresses).await;
    }
}
async fn recovery(failure: Failure, location: &NetLocation, expected_addresses: [SocketAddr; 1]) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(answer(listener, failure)));
    let builds = Arc::new(AtomicUsize::new(0));
    let resolver = refreshing(factory(resources, address, failure, builds.clone())).await;
    let result = tokio::time::timeout(Duration::from_secs(3), resolver.resolve_location(location))
        .await
        .unwrap();
    if matches!(failure, Failure::NxDomain) {
        negative(result.unwrap_err(), &builds);
    } else {
        let actual = result.unwrap();
        success(actual, expected_addresses, &resolver, location, &builds).await;
    }
    server.await.unwrap();
}
fn negative(error: std::io::Error, builds: &AtomicUsize) {
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert!(
        error
            .get_ref()
            .unwrap()
            .is::<hickory_resolver::net::NetError>()
    );
    assert_eq!(builds.load(Ordering::Relaxed), 1);
}
async fn success(
    actual: Vec<SocketAddr>,
    expected_addresses: [SocketAddr; 1],
    resolver: &RefreshingResolver,
    location: &NetLocation,
    builds: &AtomicUsize,
) {
    assert_eq!(actual, expected_addresses);
    assert_eq!(builds.load(Ordering::Relaxed), 2);
    assert_eq!(
        resolver.resolve_location(location).await.unwrap(),
        expected_addresses
    );
    assert_eq!(builds.load(Ordering::Relaxed), 2);
}
async fn answer(listener: TcpListener, failure: Failure) {
    // Keeps the unanswered connection open so the lookup fails by timeout, not EOF.
    let _unanswered_connection = if matches!(failure, Failure::Timeout) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut bytes = vec![0; length as usize];
        stream.read_exact(&mut bytes).await.unwrap();
        Some(stream)
    } else {
        None
    };
    let (mut stream, _) = listener.accept().await.unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    let bytes = reply(&bytes, failure);
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
}
fn reply(bytes: &[u8], failure: Failure) -> Vec<u8> {
    let mut reply = Message::from_vec(bytes).unwrap().into_response();
    if matches!(failure, Failure::NxDomain) {
        reply.metadata.response_code = ResponseCode::NXDomain;
    } else {
        reply.add_answer(Record::from_rdata(
            reply.queries[0].name.clone(),
            60,
            RData::A(rdata::A("198.51.100.7".parse().unwrap())),
        ));
    }
    reply.to_vec().unwrap()
}
fn factory(
    resources: Arc<ResourceScope>,
    address: SocketAddr,
    failure: Failure,
    factory_builds: Arc<AtomicUsize>,
) -> ResolverFactory {
    Arc::new(move || {
        let generation = factory_builds.fetch_add(1, Ordering::Relaxed);
        let resources = resources.clone();
        Box::pin(async move {
            let resolver = build(&resources, address, failure, generation)?;
            Ok(Arc::new(resolver) as Arc<dyn BlazeCoreResolver>)
        })
    })
}
fn build(
    resources: &Arc<ResourceScope>,
    address: SocketAddr,
    failure: Failure,
    generation: usize,
) -> std::io::Result<HickoryResolver> {
    let route = direct(resources);
    let options = HickoryResolverOptions {
        ip_strategy: IpStrategy::Ipv4Only,
        request_timeout: Some(Duration::from_millis(250)),
        attempts: 0,
        ..Default::default()
    };
    if matches!(failure, Failure::NoConnections) && generation == 0 {
        HickoryResolver::build_pooled(vec![], route, options, "empty test pool".into(), resources)
    } else {
        HickoryResolver::tcp(address, route.chain, route.bootstrap, options, resources)
    }
}
async fn refreshing(factory: ResolverFactory) -> RefreshingResolver {
    RefreshingResolver::new(
        factory,
        RefreshPolicy {
            max_idle: Duration::from_secs(3600),
            retry_once_after_refresh: true,
        },
        "hostname refresh regression".into(),
    )
    .await
    .unwrap()
}
#[test]
fn test_hickory_resolver_options_default() {
    let opts = HickoryResolverOptions::default();
    assert_eq!(opts.ip_strategy, IpStrategy::default());
    assert_eq!(opts.request_timeout, Some(Duration::from_secs(5)));
    assert_eq!(opts.connect_timeout, Duration::from_secs(5));
    assert_eq!(opts.attempts, 2);
}

#[test]
fn test_hickory_resolver_options_zero_timeout() {
    let opts = HickoryResolverOptions {
        request_timeout: None,
        ..Default::default()
    };
    assert!(opts.request_timeout.is_none());
}

#[test]
fn test_hickory_resolver_options_custom() {
    let opts = HickoryResolverOptions {
        ip_strategy: IpStrategy::Ipv4Only,
        request_timeout: Some(Duration::from_secs(3)),
        connect_timeout: Duration::from_secs(1),
        attempts: 1,
        ..Default::default()
    };
    assert_eq!(opts.ip_strategy, IpStrategy::Ipv4Only);
    assert_eq!(opts.request_timeout, Some(Duration::from_secs(3)));
    assert_eq!(opts.connect_timeout, Duration::from_secs(1));
    assert_eq!(opts.attempts, 1);
}
