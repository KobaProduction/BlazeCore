use super::*;
pub(super) async fn race() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rules.json", listener.local_addr().unwrap());
    let first = source(&url, &dir.path().join("first.json"));
    let second = source(&url, &dir.path().join("second.json"));
    let mut config = configs(&first);
    config.extend(configs(&second).into_iter().skip(1));
    let task = tokio::spawn(async move { bootstrap(config, &[], &resources).await });
    serve_cache_race(&listener, &second.path).await;
    task.await.unwrap().unwrap();
    assert_eq!(std::fs::read(&first.path).unwrap(), VALID);
    assert_eq!(std::fs::read(&second.path).unwrap(), VALID);
    assert_idle(&listener).await;
    assert!(!stage_path(&second.path).exists());
}
async fn serve_cache_race(listener: &TcpListener, path: &Path) {
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    request(&mut stream).await;
    write_rule(path, OLD);
    stream.write_all(&response(200, "", VALID)).await.unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    request(&mut stream).await;
    stream.write_all(&response(200, "", VALID)).await.unwrap();
}
async fn assert_idle(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
pub(super) async fn tls() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let cache = dir.path().join("cache");
    install::create_cache_directory(&cache).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()]).unwrap();
    let cert_path = dir.path().join("client.pem");
    std::fs::write(&cert_path, certificate.cert.pem()).unwrap();
    let remote = proxy_source(&listener, &cache, &cert_path);
    let config = proxy_pem(&remote, certificate.signing_key.serialize_pem()).await;
    let tls = server_config(
        certificate.cert.pem(),
        certificate.signing_key.serialize_pem(),
    );
    let fixture = tokio::spawn(serve_tls(listener, tls));
    finish_tls(config, fixture, &resources).await;
    assert_eq!(std::fs::read(&remote.path).unwrap(), VALID);
}
async fn finish_tls(
    config: Vec<Config>,
    fixture: tokio::task::JoinHandle<()>,
    resources: &Arc<ResourceScope>,
) {
    let config = timeout(Duration::from_secs(5), bootstrap(config, &[], resources))
        .await
        .unwrap()
        .unwrap();
    fixture.await.unwrap();
    crate::config::compile_configs(config).await.unwrap();
}
fn proxy_source(listener: &TcpListener, cache: &Path, cert_path: &Path) -> RuleSource {
    let mut remote = source(
        "http://192.0.2.10:8080/rules.json",
        &cache.join("rules.json"),
    );
    remote.download.as_mut().unwrap().client_chain = serde_json::from_value(serde_json::json!({
        "address": listener.local_addr().unwrap().to_string(),
        "protocol": {"type": "tls", "sni_hostname": "proxy.invalid", "verify": false,
            "key": "client-key", "cert": cert_path,
            "protocol": {"type": "socks"}}
    }))
    .unwrap();
    remote
}
async fn proxy_pem(remote: &RuleSource, key: String) -> Vec<Config> {
    let mut config = configs(remote);
    config.push(
        serde_json::from_value(serde_json::json!({
            "pem": "client-key", "data": key
        }))
        .unwrap(),
    );
    let (config, _) = crate::config::convert_cert_paths(config).await.unwrap();
    config
}
fn server_config(cert: String, key: String) -> rustls::ServerConfig {
    crate::rustls_config_util::try_create_server_config(
        crate::rustls_config_util::ServerTlsIdentity::pem(cert.as_bytes(), key.as_bytes()),
        crate::rustls_config_util::ServerTlsSettings::new(&Default::default()),
    )
    .unwrap()
}
async fn serve_tls(listener: TcpListener, tls: rustls::ServerConfig) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
        .accept(stream)
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some("proxy.invalid"));
    let connect = socks_connect(&mut stream).await;
    assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 10, 31, 144]);
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    assert!(request(&mut stream).await.contains("host: 192.0.2.10:8080"));
    stream.write_all(&response(200, "", VALID)).await.unwrap();
    stream.flush().await.unwrap();
}
pub(super) async fn synthetic() {
    let resources = new_scope(GlobalLimits::default());
    for guard in ["fake-ip", "retained", "tun"] {
        for endpoint in ["destination", "proxy", "DNS"] {
            assert_synthetic(guard, endpoint, &resources).await;
        }
    }
}
async fn assert_synthetic(guard: &str, endpoint: &str, resources: &Arc<ResourceScope>) {
    let dir = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/rules.json", listener.local_addr().unwrap());
    let mut first = source(&url, &dir.path().join("first.json"));
    first.download.as_mut().unwrap().bootstrap_url = "tcp://127.0.0.1:1".into();
    let mut second = first.clone();
    second.path = dir.path().join("second.json");
    configure_endpoint(endpoint, &mut second);
    let mut config = pair(&first, &second);
    let ranges = apply_guard(guard, &mut config);
    assert_synthetic_error(config, &ranges, resources, endpoint).await;
    assert!(!first.path.exists());
    assert!(!second.path.exists());
    assert_idle(&listener).await;
}
fn configure_endpoint(endpoint: &str, second: &mut RuleSource) {
    match endpoint {
        "destination" => second.url = Some("http://198.18.0.1/rules.json".into()),
        "proxy" => {
            second.download.as_mut().unwrap().client_chain =
                serde_json::from_value(serde_json::json!([{"pool": ["direct", {
                    "address": "198.18.0.1:1080", "protocol": {"type": "socks"}
                }]}]))
                .unwrap()
        }
        "DNS" => second.download.as_mut().unwrap().bootstrap_url = "tcp://198.18.0.1".into(),
        _ => unreachable!(),
    }
}
fn pair(first: &RuleSource, second: &RuleSource) -> Vec<Config> {
    let mut config = configs(first);
    config.extend(configs(second).into_iter().skip(1));
    config
}
fn apply_guard(guard: &str, config: &mut Vec<Config>) -> Vec<ipnetwork::IpNetwork> {
    if guard == "retained" {
        vec!["198.18.0.0/15".parse().unwrap()]
    } else {
        config.push(
            serde_json::from_value(if guard == "tun" {
                serde_json::json!({
                    "device_name": "tun-test", "address": "198.18.0.1", "dns_hijack": true
                })
            } else {
                serde_json::json!({
                    "dns_group": "fake", "dns_servers": "system", "fake_ip": {}
                })
            })
            .unwrap(),
        );
        Vec::new()
    }
}
async fn assert_synthetic_error(
    config: Vec<Config>,
    ranges: &[ipnetwork::IpNetwork],
    resources: &Arc<ResourceScope>,
    endpoint: &str,
) {
    let error = timeout(Duration::from_secs(3), bootstrap(config, ranges, resources))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error.to_string().contains("synthetic"),
        "{endpoint}: {error}"
    );
    assert!(error.to_string().contains("second.json"), "{error}");
}
#[cfg(target_os = "linux")]
pub(super) async fn managed() {
    let resources = new_scope(GlobalLimits::default());
    const CHILD: &str = "BLAZECORE_BOOTSTRAP_PREFLIGHT_TEST";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "rule_updater::tests::bootstrap_preflights_managed_system_dns_before_any_download",
            CHILD,
            "1",
        );
        return;
    }
    assert_managed(&resources).await;
}

#[cfg(target_os = "linux")]
async fn assert_managed(resources: &Arc<ResourceScope>) {
    let dir = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut first = source(
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        &dir.path().join("first.json"),
    );
    first.download.as_mut().unwrap().bootstrap_url = "tcp://192.0.2.53".into();
    let mut second = first.clone();
    second.path = dir.path().join("second.json");
    second.download.as_mut().unwrap().bootstrap_url = "system".into();
    let error = managed_error(pair(&first, &second), resources).await;
    assert!(
        error.to_string().contains("system DNS endpoint overlaps"),
        "{error}"
    );
    assert!(error.to_string().contains("second.json"), "{error}");
    assert!(!first.path.exists() && !second.path.exists());
    assert_idle(&listener).await;
}
#[cfg(target_os = "linux")]
fn managed_policy(
    endpoints: Vec<std::net::SocketAddr>,
) -> Arc<crate::socket_policy::LinuxSocketPolicy> {
    let addresses = vec!["10.233.0.1/30".parse().unwrap()];
    crate::socket_policy::LinuxSocketPolicy::new("tun-test".into(), 1, 1, addresses, endpoints)
        .unwrap()
}

#[cfg(target_os = "linux")]
async fn managed_error(configs: Vec<Config>, resources: &Arc<ResourceScope>) -> io::Error {
    let endpoints = vec!["198.18.0.53:53".parse().unwrap()];
    let policy = managed_policy(endpoints.clone());
    let egress = crate::socket_util::EgressSockets::ManagedLinux(policy.clone());
    let clock = Arc::default();
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &egress,
    );
    let managed = crate::dns::controlled_bootstrap_for(&endpoints, &factory).unwrap();
    policy.set_bootstrap(&managed).unwrap();
    managed_bootstrap(configs, &factory).await
}
#[cfg(target_os = "linux")]
async fn managed_bootstrap(
    configs: Vec<Config>,
    factory: &ClientTransportFactory<'_>,
) -> io::Error {
    timeout(
        Duration::from_secs(3),
        bootstrap_for_workers(
            configs,
            &["198.18.0.0/15".parse().unwrap()],
            MemorySources::new(),
            factory,
            RefreshOptions::default(),
        ),
    )
    .await
    .unwrap()
    .err()
    .unwrap()
}
pub(super) async fn retained() {
    let resources = new_scope(GlobalLimits::default());
    let dir = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = source(
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        &dir.path().join("cache.json"),
    );
    let error = bootstrap(
        configs(&source),
        &["127.0.0.0/8".parse().unwrap()],
        &resources,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("synthetic"), "{error}");
    assert_idle(&listener).await;
    assert!(!source.path.exists());
}
#[derive(Debug)]
struct Bootstrap {
    address: std::net::SocketAddr,
    calls: std::sync::atomic::AtomicUsize,
}
impl crate::resolver::Resolver for Bootstrap {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().to_string(), "synthetic.invalid");
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let address = self.address;
        Box::pin(async move { Ok(vec![address]) })
    }
}
pub(super) async fn resolved() {
    let resources = new_scope(GlobalLimits::default());
    for downstream in [false, true] {
        check_resolved(&resources, downstream).await;
    }
}
async fn check_resolved(resources: &Arc<ResourceScope>, downstream: bool) {
    let dir = directory();
    let path = dir.path().join("cache.json");
    write_rule(&path, OLD);
    let original = std::fs::metadata(&path).unwrap();
    let forbidden = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = TcpListener::bind("[::1]:0").await.unwrap();
    let resolver = Arc::new(Bootstrap {
        address: forbidden.local_addr().unwrap(),
        calls: Default::default(),
    });
    let source = synthetic_source(&first, &resolver, &path, downstream);
    let dns = synthetic_dns(&source, resources, resolver.clone());
    assert_download_error(&source, &dns, downstream).await;
    assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_idle(&forbidden).await;
    assert_idle(&first).await;
    assert_preserved(&path, &original);
}
fn synthetic_source(
    first: &TcpListener,
    resolver: &Bootstrap,
    path: &Path,
    downstream: bool,
) -> RuleSource {
    let url = if downstream {
        format!("http://{}/rules", first.local_addr().unwrap())
    } else {
        format!("http://synthetic.invalid:{}/rules", resolver.address.port())
    };
    let mut source = source(&url, path);
    let download = source.download.as_mut().unwrap();
    download.bootstrap_url = "bootstrap".into();
    if downstream {
        download.client_chain = serde_json::from_value(serde_json::json!([
                {"address": first.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}},
                {"address": format!("synthetic.invalid:{}", resolver.address.port()), "protocol": {"type": "socks"}}
            ])).unwrap();
    }
    source
}
fn synthetic_dns(
    source: &RuleSource,
    resources: &Arc<ResourceScope>,
    resolver: Arc<Bootstrap>,
) -> DnsRegistry {
    let mut dns = DnsRegistry::for_rule_bootstrap(
        &configs(source),
        &["127.0.0.1/32".parse().unwrap()],
        GlobalLimits::default(),
        resources,
    )
    .unwrap();
    dns.register("bootstrap".into(), resolver);
    dns
}
async fn assert_download_error(source: &RuleSource, dns: &DnsRegistry, downstream: bool) {
    let error = download_error(source, dns).await;

    assert_eq!(
        error.to_string(),
        if downstream {
            "configured rule download chain failed"
        } else {
            "rule download bootstrap lookup failed"
        }
    );
}
async fn download_error(source: &RuleSource, dns: &DnsRegistry) -> io::Error {
    let transfer = Transfer {
        dns,
        global: GlobalLimits::default(),
        limits: Limits {
            connect: Duration::from_secs(1),
            ..Default::default()
        },
    };
    fetch(source, &transfer).await.err().unwrap()
}
