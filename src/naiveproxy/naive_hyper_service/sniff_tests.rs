use super::*;
use crate::http2::stream::H2MultiStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

async fn connect(
    config: Arc<NaiveServiceConfig>,
    destination: &str,
    padded: bool,
) -> (
    h2_test_peer::Peer,
    Response<h2::RecvStream>,
    h2::SendStream<Bytes>,
) {
    let mut peer = h2_test_peer::Peer::new(config, &h2::client::Builder::new()).await;
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(destination)
        .version(http::Version::HTTP_2)
        .header("proxy-authorization", "Basic dXNlcjpwYXNz");
    if padded {
        request = request
            .header("padding", "test")
            .header("padding-type-request", "1");
    }
    let (response, send) = peer.request(request.body(()).unwrap(), false).await;
    (peer, response, send)
}

use crate::routing::ingress::tests::{PacketMode, UdpCase, UdpFixture};
use crate::tcp::ingress::tests::FakeTcpCase;
#[tokio::test]
async fn fake_dns_udp_modes() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for fixed in [false, true] {
            for case in UdpCase::ALL {
                udp_mode(case, fixed).await;
            }
        }
    })
    .await
    .unwrap();
}

async fn udp_mode(case: UdpCase, fixed: bool) {
    let mut tasks = JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let fixture = UdpFixture::new(case, &mut tasks, &resources).await;
    let mode = packet_mode(fixed);
    let config = udp_config(&fixture, resources);
    let (_carrier, response, send) =
        connect(config, &format!("{UOT_V2_MAGIC_ADDRESS}:0"), true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["padding-type-reply"], "1");
    let mut peer = padded_stream(response, send, true);
    peer.write_all(&fixture.uot_header(fixed)).await.unwrap();
    peer.write_all(&fixture.request(mode)).await.unwrap();
    peer.flush().await.unwrap();
    fixture.read_reply(&mut peer, mode).await;
    wait(tasks).await;
}
fn udp_config(fixture: &UdpFixture, resources: Arc<ResourceScope>) -> Arc<NaiveServiceConfig> {
    config(
        fixture.resolver.clone(),
        fixture.selector.clone(),
        resources,
        true,
    )
}
async fn wait(mut tasks: JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}
fn config(
    resolver: Arc<dyn Resolver>,
    selector: Arc<ClientProxySelector>,
    resources: Arc<ResourceScope>,
    padded: bool,
) -> Arc<NaiveServiceConfig> {
    Arc::new(NaiveServiceConfig {
        peer: None,
        users: fixture_users(),
        fallback_path: None,
        resolver,
        proxy_selector: selector,
        udp_enabled: true,
        padding_enabled: padded,
        slots: Arc::new(crate::resources::Budget::new(None)),
        resources,
    })
}
fn padded_stream(
    response: Response<h2::RecvStream>,
    send: h2::SendStream<Bytes>,
    padded: bool,
) -> NaivePaddingStream<H2MultiStream> {
    let stream = H2MultiStream::new(send, response.into_body());
    NaivePaddingStream::new(
        stream,
        PaddingDirection::Client,
        if padded {
            PaddingType::Variant1
        } else {
            PaddingType::None
        },
    )
}
#[tokio::test]
async fn fake_dns_adapter_contract() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for padded in [false, true] {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
                FakeTcpCase::Unknown,
            ] {
                tcp_case(case, padded).await;
            }
        }
    })
    .await
    .unwrap();
}

async fn tcp_case(case: FakeTcpCase, padded: bool) {
    let mut upstreams = JoinSet::new();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver, target, payload) = case.fixture(&mut upstreams, &resources).await;
    let config = config(resolver, selector, resources, padded);
    let (_carrier, response, send) = connect(config, &target.to_string(), padded).await;
    if case == FakeTcpCase::Unknown {
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        return;
    }
    assert_eq!(response.status(), StatusCode::OK);
    let mut peer = padded_stream(response, send, padded);
    peer.write_all(&payload).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    case.assert_reply(&reply);
    wait(upstreams).await;
}
#[tokio::test]
async fn connect_validates_fake_destination_before_success() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let (selector, known) = fake_selector(&resolver);
        for (destination, status) in [
            ("198.18.0.1:443".to_string(), StatusCode::BAD_GATEWAY),
            (format!("{known}:443"), StatusCode::OK),
            ("198.18.0.1:53".into(), StatusCode::OK),
        ] {
            let config = validation_config(&resolver, &selector);
            let (_carrier, response, _) = connect(config, &destination, false).await;
            assert_eq!(response.status(), status, "{destination}");
        }
    })
    .await
    .unwrap();
}

fn fake_selector(resolver: &Arc<dyn Resolver>) -> (Arc<ClientProxySelector>, String) {
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let known = context.allocate("known.example", false).unwrap();
    let selector = Arc::new(
        ClientProxySelector::new(vec![])
            .with_fake_dns_context(Some(context))
            .unwrap(),
    );
    (selector, known.to_string())
}
fn validation_config(
    resolver: &Arc<dyn Resolver>,
    selector: &Arc<ClientProxySelector>,
) -> Arc<NaiveServiceConfig> {
    Arc::new(NaiveServiceConfig {
        peer: None,
        users: fixture_users(),
        fallback_path: None,
        resolver: resolver.clone(),
        proxy_selector: selector.clone(),
        udp_enabled: false,
        padding_enabled: false,
        slots: Arc::new(crate::resources::Budget::new(None)),
        resources: crate::resources::test_support::new_scope(Default::default()),
    })
}
#[tokio::test]
async fn padding_is_removed_before_sniff_and_early_data_is_preserved() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
        let route = padded_route(hello.clone(), &mut tasks).await;
        let (server, peer) = tokio::io::duplex(8192);
        tasks.spawn(serve_padded(server, route));
        let mut peer =
            NaivePaddingStream::new(peer, PaddingDirection::Client, PaddingType::Variant1);
        peer.write_all(&hello).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"greetinglater");
        wait(tasks).await;
    })
    .await
    .unwrap();
}
async fn padded_route(hello: Vec<u8>, tasks: &mut JoinSet<()>) -> NaiveFlowRoute {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver) =
        crate::tcp::ingress::tests::socks_target(hello, tasks, &resources).await;
    NaiveFlowRoute {
        resolver,
        proxy_selector: selector,
        udp_enabled: false,
        resources,
    }
}
async fn serve_padded(server: tokio::io::DuplexStream, route: NaiveFlowRoute) {
    let target = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
    let prepared =
        crate::tcp::ingress::PreparedTcp::new(&route.proxy_selector, target.clone(), Vec::new())
            .unwrap();
    let server = NaivePaddingStream::new(server, PaddingDirection::Server, PaddingType::Variant1);
    handle_naive_stream(server, target, Some(prepared), route, "test")
        .await
        .unwrap();
}

fn packet_mode(fixed: bool) -> PacketMode {
    if fixed {
        PacketMode::Fixed
    } else {
        PacketMode::Uot
    }
}
