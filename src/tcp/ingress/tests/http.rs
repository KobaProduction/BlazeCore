use super::*;
use crate::resources::ResourceScope;

fn host_target(fake: bool, context: &crate::dns::DnsContext) -> NetLocation {
    if fake {
        NetLocation::from_ip_addr(context.allocate("restored.example", false).unwrap(), 443)
    } else {
        NetLocation::from_str(TARGET, None).unwrap()
    }
}
fn host_selector(
    fake: bool,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> (ClientProxySelector, NetLocation) {
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let target = host_target(fake, &context);
    let rule = crate::config::test_support::from_json(
        serde_json::json!({"masks":"sniff.example:443","action":"allow"}),
    )
    .unwrap();
    let selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
        vec![rule],
        resolver.clone(),
        resources,
    )
    .unwrap()
    .with_sniff(true)
    .with_fake_dns_context(fake.then_some(context))
    .unwrap();
    (selector, target)
}
fn assert_allowed(route: TcpRoute<'_>, fake: bool) {
    let TcpRouteTarget::Forward(ConnectDecision::Allow {
        remote_location, ..
    }) = route.target
    else {
        panic!("Host-only rule did not match")
    };
    assert_eq!(
        remote_location.location().to_string(),
        if fake { "restored.example:443" } else { TARGET }
    );
}
#[tokio::test]
async fn http_host_routes_only_the_original_destination_and_port() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for fake in [false, true] {
        let (selector, target) = host_selector(fake, &resolver, &resources);
        let bytes = b"GET / HTTP/1.1\r\nHost: SnIfF.Example.:80\r\n\r\n";
        for split in [0, 5, bytes.len()] {
            let prepared =
                PreparedTcp::new(&selector, target.clone(), bytes[..split].to_vec()).unwrap();
            assert_eq!(prepared.needs_sniff_read(), split < bytes.len());
            let route = prepared
                .route(&mut &bytes[split..], &selector, &resolver)
                .await
                .unwrap();
            assert_eq!(route.wire_destination, target);
            assert_eq!(route.prefix, bytes);
            assert_allowed(route, fake);
        }
    }
}

fn example() -> crate::config::ResolvedServerConfig {
    use crate::config::ResolvedServerProxyConfig;

    let example = include_str!("../../../../examples/http_host_sniffing.json");
    let records = crate::config::load_config_str(example).unwrap();
    let mut configs = crate::config::create_server_configs(records).unwrap();
    let crate::config::ResolvedConfig::Server(config) = configs.configs.remove(0) else {
        panic!("expected server config")
    };
    assert!(matches!(
        config.protocol,
        ResolvedServerProxyConfig::Socks {
            username: Some(_),
            password: Some(_),
            ..
        }
    ));
    config
}
fn cases() -> [(&'static str, bool); 14] {
    [
        ("0.0.0.0:80", true),
        ("[::]:80", true),
        ("[::ffff:0.0.0.0]:80", true),
        ("10.0.0.1:80", true),
        ("172.16.0.1:80", true),
        ("192.168.0.1:80", true),
        ("127.0.0.1:80", true),
        ("169.254.169.254:80", true),
        ("[::1]:80", true),
        ("[fc00::1]:80", true),
        ("[fe80::1]:80", true),
        ("[::ffff:127.0.0.1]:80", true),
        ("192.0.2.1:80", false),
        ("[2001:db8::1]:80", false),
    ]
}

async fn check_rule(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    target: &str,
    bytes: Vec<u8>,
    blocked: bool,
) {
    let target = NetLocation::from_str(target, None).unwrap();
    let prepared = PreparedTcp::new(selector, target, bytes.clone()).unwrap();
    assert!(!prepared.needs_sniff_read());
    let route = prepared
        .route(&mut tokio::io::empty(), selector, resolver)
        .await
        .unwrap();
    assert_eq!(
        matches!(
            route.target,
            TcpRouteTarget::Forward(ConnectDecision::Block)
        ),
        blocked
    );
    assert_eq!(route.prefix, bytes);
}
#[tokio::test]
async fn http_sniff_example_blocks_private_targets_before_host_allows() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = example();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let rules = config.rules.into_vec();
    let selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
        rules,
        resolver.clone(),
        &resources,
    )
    .unwrap()
    .with_sniff(config.sniff);
    for (target, blocked) in cases() {
        let bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        check_rule(&selector, &resolver, target, bytes, blocked).await;
    }
}
type HttpRequestCase = (&'static str, Vec<u8>, bool);

fn requests(enabled: bool) -> [HttpRequestCase; 4] {
    [
        (TARGET, crate::sniff::tests::http_request(), enabled),
        (
            "supplied.example:443",
            crate::sniff::tests::http_request(),
            false,
        ),
        (
            TARGET,
            b"GET / HTTP/1.1\r\nHost: sniff.example\r\nHost: other.example\r\n\r\n".to_vec(),
            false,
        ),
        (
            TARGET,
            b"GET / HTTP/1.1\r\n\r\nHost: sniff.example".to_vec(),
            false,
        ),
    ]
}
#[tokio::test]
async fn http_sniff_eligibility_and_misses_keep_ordinary_routing() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for enabled in [false, true] {
        let rules = crate::config::test_support::from_json_str(
            r#"[{"masks":"sniff.example","action":"block"},{"masks":"0.0.0.0/0","action":"allow"}]"#,
        )
        .unwrap();
        let selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
            rules,
            resolver.clone(),
            &resources,
        )
        .unwrap()
        .with_sniff(enabled);
        for (target, bytes, blocked) in requests(enabled) {
            check_rule(&selector, &resolver, target, bytes, blocked).await;
        }
    }
}

async fn local_dns(selector: &ClientProxySelector, resolver: &Arc<dyn Resolver>) {
    let target = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let prepared = PreparedTcp::new(selector, target.clone(), Vec::new()).unwrap();
    assert!(!prepared.needs_sniff_read());
    let mut no_read = tokio::io::empty();
    let routed = tokio::time::timeout(
        std::time::Duration::from_millis(10),
        prepared.connect(&mut no_read, selector, resolver),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(routed.wire_destination, target);
    assert!(routed.setup.is_some());
}
async fn restored(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    context: &crate::dns::DnsContext,
) {
    let mut no_read = tokio::io::empty();
    let ip = context.allocate("restored.example", false).unwrap();
    let target = NetLocation::from_str(&format!("{ip}:443"), None).unwrap();
    assert!(
        PreparedTcp::new(selector, target.clone(), Vec::new())
            .unwrap()
            .needs_sniff_read()
    );
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let prepared = PreparedTcp::new(selector, target, hello.clone()).unwrap();
    assert!(!prepared.needs_sniff_read());
    let routed = prepared
        .connect(&mut no_read, selector, resolver)
        .await
        .unwrap();
    assert!(routed.setup.is_none());
    assert_eq!(routed.prefix, hello);
}

#[tokio::test]
async fn local_dns_is_ready_without_a_query_and_fake_names_are_probed() {
    use crate::dns::DnsContext;
    use crate::dns::fake_ip::FakeIpOptions;
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let context = Arc::new(DnsContext::new(FakeIpOptions::default(), resolver.clone()).unwrap());
    let selector = ClientProxySelector::new(vec![crate::client_proxy_selector::ConnectRule::new(
        vec![crate::address::NetLocationMask::from("sniff.example").unwrap()],
        crate::client_proxy_selector::ConnectAction::Block,
    )])
    .with_sniff(true)
    .with_fake_dns_context(Some(context.clone()))
    .unwrap();
    local_dns(&selector, &resolver).await;
    restored(&selector, &resolver, &context).await;
}
