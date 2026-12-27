use super::*;
use crate::resolver::ResolveFuture;
use TargetStrategy::*;
use std::sync::Mutex;

mod transport;

#[derive(Debug, Default)]
struct Answers {
    queries: Mutex<Vec<Option<bool>>>,
    ipv4: bool,
    ipv6: bool,
}

impl Answers {
    fn single_family(ipv6: bool) -> Self {
        Self {
            queries: Mutex::default(),
            ipv4: !ipv6,
            ipv6,
        }
    }

    fn respond(&self, family: Option<bool>) -> ResolveFuture {
        self.queries.lock().unwrap().push(family);
        let mut addresses = Vec::new();
        if self.ipv4 && family != Some(true) {
            addresses.push("192.0.2.1:443".parse().unwrap());
        }
        if self.ipv6 && family != Some(false) {
            addresses.push("[2001:db8::1]:443".parse().unwrap());
        }
        Box::pin(async move { Ok(addresses) })
    }

    fn observed(&self) -> Vec<Option<bool>> {
        std::mem::take(&mut *self.queries.lock().unwrap())
    }
}

impl Resolver for Answers {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        self.respond(None)
    }

    fn resolve_family(&self, _: &NetLocation, ipv6: bool) -> ResolveFuture {
        self.respond(Some(ipv6))
    }
}

fn host() -> ResolvedLocation {
    NetLocation::from_str("app.test:443", None).unwrap().into()
}

async fn address(strategy: TargetStrategy, answers: &Arc<Answers>) -> io::Result<ResolvedLocation> {
    let resolver: Arc<dyn Resolver> = answers.clone();
    destination(strategy, host(), &resolver).await
}

#[tokio::test]
async fn as_is_preserves_domain_and_literals_skip_all_resolution() {
    let answers = Arc::new(Answers::default());
    let resolver: Arc<dyn Resolver> = answers.clone();
    let mut name = host();
    name.set_resolved("192.0.2.3:443".parse().unwrap());
    let result = destination(AsIs, name, &resolver).await.unwrap();
    assert_eq!(result.location(), host().location());
    let literal = NetLocation::from_str("192.0.2.1:443", None).unwrap();
    let result = destination(ForceIPv6, (&literal).into(), &resolver)
        .await
        .unwrap();
    assert_eq!(result.location(), &literal);
    assert!(answers.observed().is_empty());
}

#[tokio::test]
async fn empty_answers_return_name_for_use_and_error_for_force() {
    let answers = Arc::new(Answers::default());
    for strategy in [UseIP, UseIPv4, UseIPv6, UseIPv4v6, UseIPv6v4] {
        let target = address(strategy, &answers).await.unwrap();
        assert_eq!(target.location(), host().location());
    }
    for strategy in [ForceIP, ForceIPv4, ForceIPv6, ForceIPv4v6, ForceIPv6v4] {
        assert_eq!(
            address(strategy, &answers).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}

#[tokio::test]
async fn family_order_falls_back_only_on_missing_preferred_address() {
    for ipv6 in [true, false] {
        let answers = Arc::new(Answers::single_family(ipv6));
        for strategy in [UseIP, ForceIP] {
            check_ip(strategy, &answers, ipv6).await;
            assert_eq!(answers.observed(), [None]);
        }
        let preferred = if ipv6 { ForceIPv6v4 } else { ForceIPv4v6 };
        check_ip(preferred, &answers, ipv6).await;
        assert_eq!(answers.observed(), [Some(ipv6)]);
        let fallback = if ipv6 { UseIPv4v6 } else { UseIPv6v4 };
        check_ip(fallback, &answers, ipv6).await;
        assert_eq!(answers.observed(), [Some(!ipv6), Some(ipv6)]);
    }
}

async fn check_ip(strategy: TargetStrategy, answers: &Arc<Answers>, ipv6: bool) {
    let target = address(strategy, answers).await.unwrap();
    let address = target.location().to_socket_addr_nonblocking().unwrap();
    assert_eq!(address.port(), 443);
    assert_eq!(address.is_ipv6(), ipv6);
}

#[tokio::test]
async fn checked_route_addresses_constrain_strategy_without_repeat_dns() {
    let answers = Arc::new(Answers::single_family(true));
    let resolver: Arc<dyn Resolver> = answers.clone();
    let mut name = host();
    let ipv4 = "192.0.2.4:443".parse().unwrap();
    let ipv6 = "[2001:db8::1]:443".parse().unwrap();
    name.set_route_candidates(vec![ipv4, ipv6]);
    let v4 = destination(ForceIPv4, name, &resolver).await.unwrap();
    assert_eq!(v4.route_candidates().unwrap(), [ipv4]);
    assert!(destination(ForceIPv6, v4.clone(), &resolver).await.is_err());
    for strategy in [UseIPv6, ForceIP, ForceIPv6v4] {
        let target = destination(strategy, v4.clone(), &resolver).await.unwrap();
        assert_eq!(target.route_candidates().unwrap(), [ipv4]);
    }
    assert!(answers.observed().is_empty());
}

#[tokio::test]
async fn forced_lookup_never_replaces_an_explicit_pin() {
    let answers = Arc::new(Answers::single_family(true));
    let resolver: Arc<dyn Resolver> = answers.clone();
    let mut name = host();
    let ipv4 = "192.0.2.4:443".parse().unwrap();
    name.set_resolved(ipv4);
    assert!(
        destination(ForceIPv6, name.clone(), &resolver)
            .await
            .is_err()
    );
    let resolved = destination(ForceIP, name, &resolver).await.unwrap();
    assert_eq!(resolved.location().to_socket_addr_nonblocking(), Some(ipv4));
    assert!(answers.observed().is_empty());
}

#[derive(Debug)]
struct Split(Arc<Answers>);

impl Resolver for Split {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("unexpected common lookup")
    }

    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        assert_eq!(route, DnsRoute::Direct);
        Some(self.0.clone())
    }
}

#[tokio::test]
async fn mixed_route_only_looks_up_direct_for_a_selected_direct_path() {
    let dns = Arc::new(Answers::single_family(false));
    let resolver: Arc<dyn Resolver> = Arc::new(Split(dns.clone()));
    let mut name = host();
    let allowed = "192.0.2.1:443".parse().unwrap();
    name.set_route_filter(vec![allowed]);
    let proxy = constrain_route(name.clone(), &resolver, false)
        .await
        .unwrap();
    assert!(proxy.route_filter().is_none());
    assert!(proxy.route_candidates().is_none());
    assert!(dns.observed().is_empty());
    let direct = constrain_route(name, &resolver, true).await.unwrap();
    assert_eq!(direct.route_candidates().unwrap(), [allowed]);
    assert_eq!(dns.observed(), [None]);
}

#[tokio::test]
async fn mixed_route_rejects_an_unapproved_direct_answer_or_late_pin() {
    let resolver: Arc<dyn Resolver> = Arc::new(Split(Arc::new(Answers::single_family(false))));
    let mut name = host();
    let allowed = "192.0.2.2:443".parse().unwrap();
    name.set_route_filter(vec![allowed]);
    let error = constrain_route(name, &resolver, true).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let mut name = host();
    name.set_route_candidates(vec![allowed]);
    name.set_resolved("192.0.2.1:443".parse().unwrap());
    let error = destination(AsIs, name, &resolver).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[derive(Debug)]
struct Preferred;

impl Resolver for Preferred {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("family strategy issued an unrestricted query")
    }

    fn resolve_family(&self, _: &NetLocation, ipv6: bool) -> ResolveFuture {
        assert!(!ipv6, "a usable A set must not trigger AAAA");
        Box::pin(async {
            Ok(vec![
                "127.0.0.2:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ])
        })
    }
}

#[tokio::test]
async fn direct_tcp_keeps_the_complete_selected_family_and_proxy_uses_one_ip() {
    let resolver: Arc<dyn Resolver> = Arc::new(Preferred);
    for mode in [ForceIPv4, ForceIPv4v6, UseIPv4, UseIPv4v6] {
        let direct = direct_tcp(mode, host(), &resolver).await.unwrap();
        let candidates = direct.route_candidates().unwrap();
        assert_eq!(candidates.len(), 2);
        let proxy = destination(mode, host(), &resolver).await.unwrap();
        let peer = proxy.location().to_socket_addr_nonblocking().unwrap();
        assert!(candidates.contains(&peer));
    }
}

#[test]
fn udp_uses_original_family_only_for_generic_ip_strategies() {
    let ipv4 = Some("192.0.2.5:443".parse().unwrap());
    let ipv6 = Some("[2001:db8::5]:443".parse().unwrap());
    assert_eq!(UseIP.for_datagram(ipv4), UseIPv4v6);
    assert_eq!(UseIP.for_datagram(ipv6), UseIPv6v4);
    assert_eq!(ForceIP.for_datagram(ipv4), ForceIPv4v6);
    assert_eq!(ForceIP.for_datagram(ipv6), ForceIPv6v4);
    assert_eq!(ForceIPv6.for_datagram(ipv4), ForceIPv6);
    assert_eq!(UseIPv4v6.for_datagram(ipv6), UseIPv4v6);
}
