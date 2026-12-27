use super::*;
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};

#[derive(Debug)]
struct Failure(Option<ResponseCode>);

impl Resolver for Failure {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        unreachable!()
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        let code = self.0;
        Box::pin(async move {
            let code = code.ok_or(io::ErrorKind::TimedOut)?;
            let mut answer = message::decode(&bytes)?.into_response();
            answer.metadata.response_code = code;
            answer.to_vec().map_err(io::Error::other)
        })
    }
}

fn failed(code: Option<ResponseCode>, preferred: bool) -> Candidate {
    let domains = if preferred {
        vec!["domain:example".to_string()]
    } else {
        vec![]
    };
    let policy = ServerPolicy {
        domains,
        ..Default::default()
    };
    Candidate::new(Arc::new(Failure(code)), &policy, IpStrategy::default()).unwrap()
}

async fn combined(
    policy: &GroupPolicy,
    first: Option<ResponseCode>,
    second: Option<ResponseCode>,
    distinct: bool,
) -> ResponseCode {
    let pool = Pool::build(
        vec![failed(first, distinct), failed(second, false)],
        policy.clone(),
    )
    .unwrap();
    let context = DnsContext::real(pool);
    let bytes = request("service.example", RecordType::A);
    let reply = context.exchange(bytes, false).await.unwrap().unwrap();
    message::decode(&reply).unwrap().metadata.response_code
}

#[tokio::test]
async fn mixed_dns_errors_do_not_publish_a_cacheable_negative_answer() {
    let nx = Some(ResponseCode::NXDomain);
    for enable_parallel_query in [false, true] {
        let policy = GroupPolicy {
            enable_parallel_query,
            ..Default::default()
        };
        for distinct in [false, true] {
            check_failures(&policy, distinct, nx).await;
        }
    }
}

async fn check_failures(policy: &GroupPolicy, distinct: bool, nx: Option<ResponseCode>) {
    let fail = Some(ResponseCode::ServFail);
    for (a, b) in [(fail, nx), (nx, fail), (None, nx), (nx, None)] {
        let code = combined(policy, a, b, distinct).await;
        assert_eq!(code, ResponseCode::ServFail);
    }
    assert_eq!(
        combined(policy, nx, nx, distinct).await,
        ResponseCode::NXDomain
    );
}

#[tokio::test]
async fn bootstrap_and_routing_request_both_families_unless_constrained() {
    for strategy in [None, Some("ipv4_only"), Some("ipv6_only")] {
        timeout(Duration::from_secs(5), verify_family(strategy))
            .await
            .unwrap();
    }
}

async fn verify_family(strategy: Option<&str>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (bootstrap, routing, _) = resolvers(socket.local_addr().unwrap(), strategy).await;
    if let Some(strategy) = strategy {
        let binding = Roles::default().bind(bootstrap.clone(), bootstrap.clone());
        let forbidden_v6 = strategy == "ipv4_only";
        let result = binding.resolve_family(&target(), forbidden_v6).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    }
    check_resolution(&socket, bootstrap, strategy).await;
    check_resolution(&socket, routing, None).await;
}

#[tokio::test]
async fn filtered_family_returns_nodata_without_io() {
    for (strategy, kind) in [
        ("ipv4_only", RecordType::AAAA),
        ("ipv6_only", RecordType::A),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (resolver, _, _) = resolvers(socket.local_addr().unwrap(), Some(strategy)).await;
        let context = DnsContext::real(resolver).with_routing(|_| DnsRoute::Direct);
        let wire = request("service.example", kind);
        let answer = context
            .exchange(wire.clone(), false)
            .await
            .unwrap()
            .unwrap();
        let message = message::decode(&answer).unwrap();
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.queries, message::decode(&wire).unwrap().queries);
        assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    }
}

#[tokio::test]
async fn allowed_family_with_real_transport_errors_still_returns_servfail() {
    let code = combined(&GroupPolicy::default(), None, None, false).await;
    assert_eq!(code, ResponseCode::ServFail);
}

async fn check_resolution(socket: &UdpSocket, resolver: Handle, strategy: Option<&str>) {
    let query = resolver.resolve_location(&target());
    let expected = match strategy {
        None => vec![RecordType::A, RecordType::AAAA],
        Some("ipv4_only") => vec![RecordType::A],
        _ => vec![RecordType::AAAA],
    };
    let (result, observed) = tokio::join!(query, serve(socket, expected.len()));
    let addresses = result.unwrap();
    assert_eq!(addresses.len(), expected.len());
    for kind in expected {
        assert!(observed.contains(&kind));
        assert!(
            addresses
                .iter()
                .any(|a| a.is_ipv6() == (kind == RecordType::AAAA))
        );
    }
}

fn dns_document(address: SocketAddr, strategy: Option<&str>) -> serde_json::Value {
    let mut server = json!({"url": format!("udp://{address}")});
    if let Some(strategy) = strategy {
        server["ip_strategy"] = json!(strategy);
    }
    json!({
        "default":{"servers":format!("udp://{address}")},
        "proxy_bootstrap":"start",
        "groups":{"start":{"servers":[server]}}
    })
}

async fn resolvers(
    address: SocketAddr,
    strategy: Option<&str>,
) -> (Handle, Handle, NetworkRevision) {
    let config = compile(dns_document(address, strategy)).unwrap();
    let scope = crate::resources::test_support::new_scope(Default::default());
    let mut registry = build_dns_registry(config.dns_groups, &scope).await.unwrap();
    let crate::config::ResolvedConfig::Server(listener) = &config.configs[0] else {
        panic!()
    };
    let inbound = registry.get_for_server(listener.dns.as_ref());
    (
        inbound.proxy_bootstrap().unwrap(),
        resolver_for(&inbound, DnsRoute::Unknown),
        scope.network_revision().clone(),
    )
}

#[derive(Debug)]
struct Records(Vec<Record>);

impl Resolver for Records {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        unreachable!()
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        let records = self.0.clone();
        Box::pin(async move {
            let mut answer = message::decode(&bytes)?.into_response();
            answer.answers = records;
            answer.to_vec().map_err(io::Error::other)
        })
    }
}

fn lookup(records: Vec<Record>, reserve: Option<&Calls>) -> ResolveFuture {
    let primary = Arc::new(Records(records));
    let first = Candidate::new(primary, &Default::default(), IpStrategy::default()).unwrap();
    let mut list = vec![first];
    if let Some(calls) = reserve {
        list.push(candidate(9, calls, &[], (false, false)));
    }
    let pool = Pool::build(list, GroupPolicy::default()).unwrap();
    let bound = Roles::default().bind(pool.clone(), pool);
    bound.resolve_family(&target(), false)
}

fn record(owner: &str, data: RData) -> Record {
    Record::from_rdata(Name::from_ascii(owner).unwrap(), 60, data)
}

fn alias(owner: &str, target: &str) -> Record {
    let name = Name::from_ascii(target).unwrap();
    record(owner, RData::CNAME(rdata::CNAME(name)))
}

#[tokio::test]
async fn unusable_answers_never_satisfy_family_or_stop_fallback() {
    let host = "service.example";
    let other = "other.example";
    for invalid in [
        vec![record(host, RData::A(rdata::A([0; 4].into())))],
        vec![record(
            host,
            RData::AAAA(rdata::AAAA(std::net::Ipv6Addr::LOCALHOST)),
        )],
        vec![record(other, RData::A(rdata::A([192, 0, 2, 1].into())))],
        vec![alias(host, other), alias(other, host)],
    ] {
        assert!(lookup(invalid.clone(), None).await.is_err());
        let calls = Calls::default();
        let ips = lookup(invalid, Some(&calls)).await.unwrap();
        assert_eq!(ips, [address(9, 443)]);
        assert_eq!(*calls.lock(), [9]);
    }
}

#[tokio::test]
async fn aliases_resolve_only_the_terminal_name_of_the_question() {
    let calls = Calls::default();
    let records = vec![
        record("other.example", RData::A(rdata::A([192, 0, 2, 1].into()))),
        record("server.example", RData::A(rdata::A([192, 0, 2, 2].into()))),
        alias("alias.example", "server.example"),
        alias("service.example", "alias.example"),
    ];
    let ips = lookup(records, Some(&calls)).await.unwrap();
    assert_eq!(ips, [address(2, 443)]);
    assert!(calls.lock().is_empty());
}

#[tokio::test]
async fn embedded_network_change_refreshes_a_cached_udp_answer_without_restart() {
    timeout(Duration::from_secs(5), refresh_cached_answer())
        .await
        .unwrap();
}

async fn refresh_cached_answer() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (bootstrap, _, revision) = resolvers(socket.local_addr().unwrap(), Some("ipv4_only")).await;
    for id in [21, 22] {
        let query = bootstrap.resolve_location(&target());
        let (result, observed) = tokio::join!(query, serve_address(&socket, 1, id));
        assert_eq!(observed, [RecordType::A]);
        assert_eq!(result.unwrap(), [address(id, 443)]);
        let cached = bootstrap.resolve_location(&target()).await.unwrap();
        assert_eq!(cached, [address(id, 443)]);
        revision.embedded_path_changed();
    }
}

#[cfg(windows)]
#[tokio::test]
async fn managed_windows_rebind_stops_dns_until_routes_are_ready() {
    let revision = NetworkRevision::default();
    let observer = revision.observer();
    observer.start();
    let calls = Calls::default();
    let trace = calls.clone();
    let resolver = revision::native(&revision, move || recorder(3, &trace));
    observer.begin_reconcile();
    let stale = resolver.resolve_location(&target()).await.unwrap_err();
    assert_eq!(stale.kind(), io::ErrorKind::Interrupted);
    assert!(calls.lock().is_empty());
    observer.finish_reconcile(observer.checkpoint());
    let fresh = resolver.resolve_location(&target()).await.unwrap();
    assert_eq!(fresh, [address(3, 443)]);
    assert_eq!(*calls.lock(), [3]);
}

async fn serve(socket: &UdpSocket, count: usize) -> Vec<RecordType> {
    serve_address(socket, count, 10).await
}

async fn serve_address(socket: &UdpSocket, count: usize, id: u8) -> Vec<RecordType> {
    let mut bytes = [0; 2048];
    let mut observed = Vec::new();
    for _ in 0..count {
        let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
        let data = &bytes[..size];
        let query = message::decode(data).unwrap();
        observed.push(query.queries[0].query_type);
        let answer = reply(id, data).unwrap();
        socket.send_to(&answer, peer).await.unwrap();
    }
    observed
}
