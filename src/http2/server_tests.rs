use super::*;

async fn serve_fixture(
    stream: Box<dyn AsyncStream>,
    auth: Option<String>,
    capability: impl Into<IngressCapability> + Send + 'static,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
) -> io::Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let auth = ProxyAuth::fixture(auth.map(|token| {
        let pair = String::from_utf8(STANDARD.decode(token).unwrap()).unwrap();
        let (user, pass) = pair.split_once(':').unwrap();
        (user.into(), pass.into())
    }));
    super::serve(stream, auth, capability, resolver, &resources).await
}

use crate::http2::client::H2ClientSession;
use crate::resolver::NativeResolver;
use crate::tcp::tcp_client_handler_factory::create_test_selector;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Peer {
    session: H2ClientSession,
    server: tokio::task::JoinHandle<()>,
}

#[path = "server_tests/adapters.rs"]
mod adapters;
#[tokio::test]
async fn fake_dns_adapter_contract() {
    adapters::dns().await;
}
#[tokio::test]
async fn reply_gated_sniff_routes_and_replays_after_early_data() {
    adapters::sniff().await;
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[path = "server_tests/rejection.rs"]
mod rejection;
#[tokio::test]
async fn sniff_failures_reset_after_success_without_a_second_response() {
    rejection::failures().await;
}

#[derive(Clone, Copy)]
enum PeerMode {
    AuthenticatedBlocked,
    Mixed,
    Http,
}
async fn peer(mode: PeerMode, resolver: Arc<dyn Resolver>) -> Peer {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    peer_with_scope(mode, resolver, &resources).await
}
async fn peer_with_scope(
    mode: PeerMode,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Peer {
    let handler = peer_handler(mode, resolver, resources);
    // A tiny transport fragments both the preface and HEADERS.
    let (client, server) = tokio::io::duplex(7);
    let server = tokio::spawn(async move {
        let TcpServerSetupResult::Session(session) =
            handler.setup_server_stream(Box::new(server)).await.unwrap()
        else {
            panic!("H2 preface was dispatched as H1");
        };
        session.await;
    });
    Peer {
        session: H2ClientSession::new(Box::new(client)).await.unwrap(),
        server,
    }
}
fn peer_handler(
    mode: PeerMode,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Box<dyn TcpServerHandler> {
    let selector = peer_selector(mode, resolver.clone(), resources);
    let credentials =
        matches!(mode, PeerMode::AuthenticatedBlocked).then(|| ("user".into(), "pass".into()));
    if matches!(mode, PeerMode::Mixed) {
        Box::new(crate::mixed_handler::MixedTcpServerHandler::new(
            credentials,
            None,
            selector,
            resolver,
            resources,
        ))
    } else {
        Box::new(crate::http_handler::HttpTcpServerHandler::new(
            credentials,
            selector,
            resolver,
            resources,
        ))
    }
}
fn peer_selector(
    mode: PeerMode,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<ClientProxySelector> {
    Arc::new(if matches!(mode, PeerMode::AuthenticatedBlocked) {
        ClientProxySelector::new(vec![])
    } else {
        create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            resources,
        )
        .unwrap()
    })
}

fn connect(target: &str) -> Request<()> {
    Request::builder()
        .method(Method::CONNECT)
        .uri(target)
        .body(())
        .unwrap()
}

#[path = "server_tests/shutdown.rs"]
mod shutdown;
#[tokio::test]
async fn connect_racing_idle_goaway_is_not_cut_off_by_the_shutdown_deadline() {
    shutdown::racing().await;
}
#[tokio::test]
async fn authenticated_tunnel_survives_another_streams_wrong_credentials() {
    shutdown::authenticated().await;
}
#[tokio::test]
async fn final_upload_data_survives_graceful_goaway() {
    shutdown::final_upload().await;
}

#[path = "server_tests/credit.rs"]
mod credit;
#[tokio::test]
async fn reset_cancels_a_relay_blocked_on_upstream() {
    credit::cancellation().await;
}
#[tokio::test]
async fn unread_upload_does_not_exhaust_connection_credit() {
    credit::unread().await;
}

#[path = "server_tests/authentication.rs"]
mod authentication;
#[tokio::test]
async fn h1_method_sharing_preface_prefix_remains_h1() {
    authentication::preface().await;
}
#[tokio::test]
async fn missing_auth_can_be_retried_but_every_stream_must_authenticate() {
    authentication::missing().await;
}
#[tokio::test]
async fn wrong_or_duplicate_credentials_close_the_carrier() {
    authentication::wrong().await;
}
#[tokio::test(start_paused = true)]
async fn idle_timeout_ignores_pings_and_rejected_requests() {
    authentication::idle().await;
}
#[test]
fn connect_authority_and_method_validation() {
    authentication::authority();
}

#[path = "server_tests/admission.rs"]
mod admission;
#[tokio::test]
async fn admission_permits_are_released_on_reset_and_owner_drop() {
    admission::permits().await;
}
#[tokio::test]
async fn non_connect_and_failed_dial_do_not_receive_success() {
    admission::failure().await;
}
#[tokio::test]
async fn concurrent_tunnels_preserve_banners_half_close_and_reset_isolation() {
    admission::concurrent().await;
}

fn pending_resolver() -> Arc<PendingResolver> {
    Arc::new(PendingResolver {
        started: Arc::new(tokio::sync::Notify::new()),
        dropped: Arc::new(tokio::sync::Notify::new()),
    })
}
#[derive(Debug)]
struct PendingResolver {
    started: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
}

impl Resolver for PendingResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        struct Guard(Arc<tokio::sync::Notify>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }
        let guard = Guard(self.dropped.clone());
        self.started.notify_one();
        Box::pin(async move {
            let _guard = guard;
            std::future::pending().await
        })
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_setup_times_out_without_premature_success() {
    let resolver = pending_resolver();
    let mut peer = peer(PeerMode::Http, resolver.clone()).await;
    let start = tokio::time::Instant::now();
    let (response, _) = peer
        .session
        .open(connect("pending.test:443"))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::GATEWAY_TIMEOUT);
    assert!(start.elapsed() >= std::time::Duration::from_secs(60));
    resolver.dropped.notified().await;
}

#[tokio::test]
async fn reset_and_connection_teardown_cancel_pending_setup() {
    for close_connection in [false, true] {
        let resolver = pending_resolver();
        let mut peer = peer(PeerMode::Http, resolver.clone()).await;
        cancel_opening(&mut peer, &resolver, close_connection).await;
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            resolver.dropped.notified(),
        )
        .await
        .unwrap();
    }
}
async fn cancel_opening(peer: &mut Peer, resolver: &PendingResolver, close_connection: bool) {
    let opening = peer.session.open(connect("pending.test:443"));
    tokio::pin!(opening);
    tokio::select! {
        _ = resolver.started.notified() => {},
        _ = &mut opening => panic!("CONNECT completed before upstream setup"),
    }
    if close_connection {
        peer.server.abort();
    }
}

#[path = "server_tests/routes.rs"]
mod routes;
#[tokio::test(start_paused = true)]
async fn reset_cancels_both_sniff_probe_and_post_sniff_dial() {
    routes::cancellation().await;
}
#[tokio::test]
async fn concurrent_streams_keep_independent_http_host_routes() {
    routes::concurrent().await;
}
