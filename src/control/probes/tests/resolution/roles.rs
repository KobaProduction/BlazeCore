use super::*;
use crate::{dns::DnsRoute, resolver::ResolveFuture};
use tokio::net::TcpListener;

#[derive(Debug)]
struct Bootstrap(SocketAddr);

impl Resolver for Bootstrap {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(location.address().hostname(), Some("edge.example"));
        Answers(vec![self.0]).resolve_location(location)
    }
}

#[derive(Clone, Debug)]
struct Roles {
    peer: SocketAddr,
    target: SocketAddr,
    selected: Option<DnsRoute>,
}

impl Resolver for Roles {
    fn network_epoch(&self) -> u64 {
        42
    }

    fn route_resolver(&self, route: DnsRoute) -> Option<Arc<dyn Resolver>> {
        Some(Arc::new(Self {
            selected: Some(route),
            ..self.clone()
        }))
    }

    fn proxy_bootstrap(&self) -> Option<Arc<dyn Resolver>> {
        Some(Arc::new(Bootstrap(self.peer)))
    }

    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(self.selected, Some(DnsRoute::Proxy));
        assert_eq!(location.address().hostname(), Some("probe.invalid"));
        Answers(vec![self.target]).resolve_location(location)
    }

    fn resolve_family(&self, location: &NetLocation, ipv6: bool) -> ResolveFuture {
        assert!(!ipv6, "a policy denial must stop family fallback");
        self.resolve_location(location)
    }
}

fn fixture(listener: &TcpListener, strategy: &str, answer: &str) -> Generation {
    let peer = listener.local_addr().unwrap();
    let mut catalog = catalog();
    let client = crate::config::test_support::from_json(json!({
        "address": format!("edge.example:{}",peer.port()),
        "target_strategy": strategy,
        "protocol": {"type":"http"},
    }))
    .unwrap();
    catalog
        .nodes
        .insert("http".into(), CatalogNode::Leaf(Box::new(client)));
    let resolver = Roles {
        peer,
        target: answer.parse().unwrap(),
        selected: None,
    };
    generation(catalog, Arc::new(resolver))
}

async fn serve_proxy(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"CONNECT 192.0.2.1:80 HTTP/1.1\r\n"));
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    serve_head(stream).await;
}

#[tokio::test]
async fn probe_routes_target_and_bootstraps_proxy_separately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let generation = fixture(&listener, "ForceIP", "192.0.2.1:80");
    let query = query();
    let resolver =
        ProbeResolver::for_query(generation.probes.resolver.clone(), &[], &query).unwrap();
    assert_eq!(resolver.network_epoch(), 42);
    tokio::time::timeout(Duration::from_secs(3), async {
        let probe = request(&generation, "http", &query);
        let (result, ()) = tokio::join!(probe, serve_proxy(listener));
        assert!(result.unwrap().delay > 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn protected_probe_target_never_falls_back_to_hostname_or_other_family() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for strategy in ["UseIPv4v6", "ForceIP", "UseIP"] {
        let generation = fixture(&listener, strategy, "127.0.0.1:80");
        let query = query();
        let probe = request(&generation, "http", &query);
        let error = tokio::time::timeout(Duration::from_secs(2), probe)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(local_failure(&error));
    }
    assert_no_connections(listener).await;
}
