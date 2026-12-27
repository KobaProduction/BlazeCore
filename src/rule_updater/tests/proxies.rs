use super::*;
#[derive(Debug)]
struct Bootstrap {
    port: u16,
    calls: std::sync::atomic::AtomicUsize,
}
impl crate::resolver::Resolver for Bootstrap {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().to_string(), "remote.invalid");
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], self.port));
        Box::pin(async move { Ok(vec![address]) })
    }
}
pub(super) async fn explicit() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let path = dir.path().join("rules.json");
    let (url, fixture) = serve(response(200, "", VALID)).await;
    let url = url::Url::parse(&url).unwrap();
    let resolver = Arc::new(Bootstrap {
        port: url.port().unwrap(),
        calls: Default::default(),
    });
    let mut dns = DnsRegistry::new(&resources);
    dns.register("bootstrap".into(), resolver.clone());
    download_for_port(&url, &path, &dns).await;
    fixture.await.unwrap();
    assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
}
async fn download_for_port(url: &url::Url, path: &Path, dns: &DnsRegistry) {
    let port = url.port().unwrap();
    let remote = format!("http://remote.invalid:{port}/rules?token=QUERY_SECRET");
    let mut source = source(&remote, path);
    source.download.as_mut().unwrap().bootstrap_url = "bootstrap".into();
    let downloaded = fetch(&source, &Transfer::new(dns, GlobalLimits::default()))
        .await
        .unwrap();
    Install::save(
        &source.path,
        downloaded.bytes,
        downloaded.loaded.digest,
        None,
    )
    .await
    .unwrap();
}
#[derive(Debug)]
struct RouteResolver {
    first: std::net::SocketAddr,
    calls: std::sync::Mutex<Vec<String>>,
}
impl crate::resolver::Resolver for RouteResolver {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        let name = location.address().to_string();
        let addresses = match name.as_str() {
            "first.invalid" => vec![self.first],
            "second.invalid" => vec![
                "127.0.0.3:1080".parse().unwrap(),
                "127.0.0.2:1080".parse().unwrap(),
            ],
            "remote.invalid" => vec!["192.0.2.10:8080".parse().unwrap()],
            _ => panic!("unexpected bootstrap lookup: {location}"),
        };
        self.calls.lock().unwrap().push(name);
        Box::pin(async move { Ok(addresses) })
    }
}
async fn socks(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), expected: [u8; 10]) {
    let connect = socks_connect(stream).await;
    assert_eq!(connect, expected);
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
}
async fn serve_second(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    socks(&mut stream, [5, 1, 0, 1, 192, 0, 2, 10, 31, 144]).await;
    assert!(
        request(&mut stream)
            .await
            .contains("host: remote.invalid:8080")
    );
    stream.write_all(&response(200, "", VALID)).await.unwrap();
    stream.flush().await.unwrap();
}
pub(super) async fn multihop() {
    let resources = new_scope(GlobalLimits::default());
    for tls in [false, true] {
        let dir = directory();
        let path = dir.path().join("cache.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolver = Arc::new(RouteResolver {
            first: listener.local_addr().unwrap(),
            calls: Default::default(),
        });
        let mut dns = DnsRegistry::new(&resources);
        dns.register("bootstrap".into(), resolver.clone());
        let source = route_source(&path, tls, &resolver);
        let fixture = tokio::spawn(serve_route(listener, tls));
        check_transfer(&source, &dns, fixture).await;
        check_lookups(&resolver);
    }
}
async fn check_transfer(
    source: &RuleSource,
    dns: &DnsRegistry,
    fixture: tokio::task::JoinHandle<()>,
) {
    let downloaded = fetch(source, &Transfer::new(dns, GlobalLimits::default()))
        .await
        .unwrap();
    drop(downloaded);
    timeout(Duration::from_secs(5), fixture)
        .await
        .unwrap()
        .unwrap();
}
fn check_lookups(resolver: &RouteResolver) {
    assert_eq!(
        *resolver.calls.lock().unwrap(),
        [
            "remote.invalid",
            "second.invalid",
            "first.invalid",
            "first.invalid"
        ]
    );
}
fn route_source(path: &Path, tls: bool, resolver: &RouteResolver) -> RuleSource {
    let mut source = source("http://remote.invalid:8080/rules", path);
    let second = if tls {
        serde_json::json!({"type": "tls", "verify": false, "protocol": {"type": "socks"}})
    } else {
        serde_json::json!({"type": "socks"})
    };
    source.download.as_mut().unwrap().bootstrap_url = "bootstrap".into();
    source.download.as_mut().unwrap().client_chain = serde_json::from_value(serde_json::json!([
            {"address": format!("first.invalid:{}", resolver.first.port()), "protocol": {"type": "socks"}},
            {"address": "second.invalid:1080", "protocol": second}
        ])).unwrap();
    source
}
async fn serve_route(listener: TcpListener, tls: bool) {
    let (mut rejected, _) = listener.accept().await.unwrap();
    assert_eq!(
        socks_connect(&mut rejected).await,
        [5, 1, 0, 1, 127, 0, 0, 3, 4, 56]
    );
    rejected
        .write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    drop(rejected);
    let (mut stream, _) = listener.accept().await.unwrap();
    socks(&mut stream, [5, 1, 0, 1, 127, 0, 0, 2, 4, 56]).await;
    if tls {
        serve_secure(stream).await;
    } else {
        serve_second(stream).await;
    }
}
async fn serve_secure(stream: TcpStream) {
    let certificate = rcgen::generate_simple_self_signed(vec!["second.invalid".into()]).unwrap();
    let config = crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity::pem(
            certificate.cert.pem().as_bytes(),
            certificate.signing_key.serialize_pem().as_bytes(),
        ),
        crate::rustls_config_util::ServerTlsSettings::new(&Default::default()),
    )
    .unwrap();
    let stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some("second.invalid"));
    serve_second(stream).await;
}
#[derive(Debug)]
struct Fallback(Vec<std::net::SocketAddr>);
impl crate::resolver::Resolver for Fallback {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().to_string(), "proxy.invalid");
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}
pub(super) async fn fallback() {
    let resources = new_scope(GlobalLimits::default());
    for direct_first in [false, true] {
        let dir = directory();
        let path = dir.path().join("rules.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dns = fallback_registry(address, &resources).await;
        let source = proxy_source(&path, address, direct_first);
        let fixture = tokio::spawn(serve_fallback(listener));
        drop(
            fetch(&source, &Transfer::new(&dns, GlobalLimits::default()))
                .await
                .unwrap(),
        );
        fixture.await.unwrap();
    }
}
async fn fallback_registry(
    address: std::net::SocketAddr,
    resources: &Arc<ResourceScope>,
) -> DnsRegistry {
    let refused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused_address = refused.local_addr().unwrap();
    drop(refused);
    let mut dns = DnsRegistry::new(resources);
    dns.register(
        "bootstrap".into(),
        Arc::new(Fallback(vec![refused_address, address])),
    );
    dns
}
fn proxy_source(path: &Path, address: std::net::SocketAddr, direct_first: bool) -> RuleSource {
    let mut source = source("http://192.0.2.1:8080/rules", path);
    let proxy = serde_json::json!({"address": format!("proxy.invalid:{}", address.port()), "protocol": {"type": "socks"}});
    let hops = if direct_first {
        serde_json::json!([{"protocol": {"type": "direct"}}, proxy])
    } else {
        serde_json::json!([proxy])
    };
    source.download.as_mut().unwrap().client_chain = serde_json::from_value(hops).unwrap();
    source.download.as_mut().unwrap().bootstrap_url = "bootstrap".into();
    source
}
async fn serve_fallback(listener: TcpListener) {
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let connect = socks_connect(&mut stream).await;
    assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 1, 31, 144]);
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    request(&mut stream).await;
    stream.write_all(&response(200, "", VALID)).await.unwrap();
}
