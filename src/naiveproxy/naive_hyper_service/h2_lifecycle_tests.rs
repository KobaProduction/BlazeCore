use std::{collections::VecDeque, time::Duration};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use super::*;
use crate::address::{NetLocationMask, ResolvedLocation};
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::config::GlobalLimits;
use crate::crypto::{TlsConnection, TlsReadMode};
use crate::naiveproxy::h2_multi_stream::H2MultiStream;
use crate::naiveproxy::setup_naive_server_stream;
use crate::resolver::ResolveFuture;
use crate::tcp::socket_connector::SocketConnector;

const PENDING_TARGET: &str = "192.0.2.1:443";
const READY_TARGET: &str = "192.0.2.1:8443";

#[derive(Debug)]
struct NoDns;

impl Resolver for NoDns {
    fn resolve_location(&self, target: &NetLocation) -> ResolveFuture {
        panic!("test with an IP literal unexpectedly requested DNS for {target}")
    }
}

#[derive(Debug)]
struct TestConnector {
    entered: Notify,
    dropped: Notify,
    ready: Mutex<VecDeque<DuplexStream>>,
}

struct NotifyOnDrop<'a>(&'a Notify);

impl Drop for NotifyOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[async_trait::async_trait]
impl SocketConnector for TestConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if target.location() == &NetLocation::from_str(PENDING_TARGET, None).unwrap() {
            let _drop = NotifyOnDrop(&self.dropped);
            self.entered.notify_one();
            return std::future::pending().await;
        }

        assert_eq!(
            target.location(),
            &NetLocation::from_str(READY_TARGET, None).unwrap()
        );
        Ok(Box::new(
            self.ready.lock().pop_front().expect("available ready dial"),
        ))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("test requests TCP CONNECT only")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

struct Peer {
    requests: h2::client::SendRequest<Bytes>,
    client: AbortOnDropHandle<Result<(), h2::Error>>,
    server: AbortOnDropHandle<()>,
}

impl Peer {
    async fn connect(&mut self, target: &str) -> (Response<h2::RecvStream>, h2::SendStream<Bytes>) {
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(target)
            .version(http::Version::HTTP_2)
            .header("proxy-authorization", "Basic dXNlcjpwYXNz")
            .body(())
            .unwrap();
        std::future::poll_fn(|cx| self.requests.poll_ready(cx))
            .await
            .unwrap();
        let (response, send) = self.requests.send_request(request, false).unwrap();
        (response.await.unwrap(), send)
    }
}

async fn peer(config: &NaiveConfig, selector: Arc<ClientProxySelector>) -> Peer {
    let (client, server) = transport().await;
    let TcpServerSetupResult::Session(session) =
        setup_naive_server_stream(server, config, selector, Arc::new(NoDns), &config.resources)
            .await
            .unwrap()
    else {
        panic!("Naive setup must return a connection session");
    };
    let server = AbortOnDropHandle::new(tokio::spawn(session));
    let (requests, connection) = h2::client::handshake(client).await.unwrap();
    let client = AbortOnDropHandle::new(tokio::spawn(connection));
    Peer {
        requests,
        client,
        server,
    }
}

async fn transport() -> (CryptoTlsStream<DuplexStream>, CryptoTlsStream<DuplexStream>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client_tls = client_connection(roots);
    let server_tls = server_connection(cert.cert.der().clone(), cert.signing_key.serialize_der());
    let (client_io, server_io) = tokio::io::duplex(8192);
    tokio::try_join!(
        CryptoTlsStream::handshake(client_io, client_tls, TlsReadMode::Stream, &[]),
        CryptoTlsStream::handshake(server_io, server_tls, TlsReadMode::Stream, &[]),
    )
    .unwrap()
}
fn client_connection(roots: rustls::RootCertStore) -> TlsConnection {
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h2".to_vec()];
    TlsConnection::new(
        rustls::ClientConnection::new(Arc::new(client_tls), "localhost".try_into().unwrap())
            .unwrap(),
    )
}
fn server_connection(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: Vec<u8>,
) -> TlsConnection {
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    TlsConnection::new(rustls::ServerConnection::new(Arc::new(server_tls)).unwrap())
}
fn lifecycle_config(max_streams: usize) -> NaiveConfig {
    let resources = crate::resources::test_support::new_scope(GlobalLimits {
        max_streams: Some(max_streams),
        max_streams_per_connection: Some(max_streams),
        ..Default::default()
    });
    NaiveConfig {
        resources,
        users: fixture_users(),
        fallback_path: None,
        udp_enabled: false,
        padding_enabled: false,
    }
}

fn connect_lifecycle_fixture(
    max_streams: usize,
    ready: impl IntoIterator<Item = DuplexStream>,
) -> (NaiveConfig, Arc<ClientProxySelector>, Arc<TestConnector>) {
    let config = lifecycle_config(max_streams);
    let connector = Arc::new(TestConnector {
        entered: Notify::new(),
        dropped: Notify::new(),
        ready: Mutex::new(ready.into_iter().collect()),
    });
    let selector = Arc::new(ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(
            None,
            ClientChainGroup::new(vec![ClientProxyChain::new(
                vec![InitialHopEntry::Direct(connector.clone())],
                vec![],
            )]),
        ),
    )]));
    (config, selector, connector)
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_disconnect_cancels_pending_connect_and_releases_stream_permit() {
    let (upstream, mut target) = tokio::io::duplex(64);
    let (config, selector, connector) = connect_lifecycle_fixture(1, [upstream]);
    let resources = &config.resources;

    timeout(Duration::from_secs(5), async {
        let mut closing = peer(&config, selector.clone()).await;
        let (pending, _pending_send) = closing.connect(PENDING_TARGET).await;
        assert_eq!(pending.status(), StatusCode::OK);
        connector.entered.notified().await;
        assert_eq!(resources.snapshot().streams.active, 1);

        let mut surviving = peer(&config, selector).await;
        refused(&mut surviving, &connector, resources).await;
        disconnect(closing, &connector, resources).await;
        check_banner(&mut surviving, &mut target, resources).await;
    })
    .await
    .expect("Naive CONNECT lifecycle did not finish before setup timeout");
}

async fn refused(surviving: &mut Peer, connector: &TestConnector, resources: &ResourceScope) {
    let (refused, _) = surviving.connect(READY_TARGET).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!connector.ready.lock().is_empty());
    assert_eq!(resources.snapshot().streams.active, 1);
}
async fn disconnect(closing: Peer, connector: &TestConnector, resources: &ResourceScope) {
    closing.client.abort();
    assert!(closing.client.await.unwrap_err().is_cancelled());
    closing.server.await.unwrap();
    connector.dropped.notified().await;
    assert_eq!(resources.snapshot().streams.active, 0);
}
async fn check_banner(surviving: &mut Peer, target: &mut DuplexStream, resources: &ResourceScope) {
    let (accepted, accepted_send) = surviving.connect(READY_TARGET).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    target.write_all(b"ready").await.unwrap();
    let mut tunnel = H2MultiStream::new(accepted_send, accepted.into_body());
    let mut banner = [0; 5];
    tunnel.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"ready");
    assert_eq!(resources.snapshot().streams.active, 1);
}
#[tokio::test(flavor = "current_thread")]
async fn connect_early_return_finishes_response_while_upload_is_open() {
    timeout(Duration::from_secs(5), async {
        let config = lifecycle_config(1);
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let mut carrier = peer(&config, selector).await;
        let disabled_uot = format!("{UOT_V2_MAGIC_ADDRESS}:0");
        for target in [READY_TARGET, disabled_uot.as_str()] {
            expect_early_end(&mut carrier, target).await;
            assert_eq!(config.resources.snapshot().streams.active, 0);
        }
    })
    .await
    .expect("Naive CONNECT did not finish its response after the early return");
}

async fn expect_early_end(carrier: &mut Peer, target: &str) {
    let (response, mut upload) = carrier.connect(target).await;
    assert_eq!(response.status(), StatusCode::OK, "{target}");
    let mut body = response.into_body();
    while let Some(frame) = body.data().await {
        assert!(
            frame
                .expect("response should finish without a reset")
                .is_empty()
        );
    }
    // After END_STREAM, h2 can stop the still-open request with NO_ERROR.
    let reason = std::future::poll_fn(|cx| upload.poll_reset(cx))
        .await
        .unwrap();
    assert_eq!(reason, h2::Reason::NO_ERROR, "{target}");
}
#[tokio::test(flavor = "current_thread")]
async fn resetting_pending_connect_releases_only_its_stream_permit() {
    let (sibling_upstream, mut sibling_target) = tokio::io::duplex(64);
    let (next_upstream, mut next_target) = tokio::io::duplex(64);
    let (config, selector, connector) =
        connect_lifecycle_fixture(2, [sibling_upstream, next_upstream]);
    let resources = &config.resources;

    timeout(Duration::from_secs(5), async {
        let mut carrier = peer(&config, selector).await;
        let mut sibling = open_sibling(&mut carrier, &mut sibling_target).await;
        reset_pending(&mut carrier, &connector, resources).await;
        sibling_target.write_u8(b'R').await.unwrap();
        assert_eq!(sibling.read_u8().await.unwrap(), b'R');
        verify_next(&mut carrier, &mut next_target, resources).await;
    })
    .await
    .expect("stream reset should cancel its dial and leave the H2 carrier usable");
}

async fn open_sibling(carrier: &mut Peer, sibling_target: &mut DuplexStream) -> H2MultiStream {
    let (sibling, sibling_send) = carrier.connect(READY_TARGET).await;
    assert_eq!(sibling.status(), StatusCode::OK);
    let mut sibling = H2MultiStream::new(sibling_send, sibling.into_body());
    sibling_target.write_u8(b'L').await.unwrap();
    assert_eq!(sibling.read_u8().await.unwrap(), b'L');
    sibling
}
async fn reset_pending(carrier: &mut Peer, connector: &TestConnector, resources: &ResourceScope) {
    let (pending, mut pending_send) = carrier.connect(PENDING_TARGET).await;
    assert_eq!(pending.status(), StatusCode::OK);
    connector.entered.notified().await;
    assert_eq!(resources.snapshot().streams.active, 2);

    pending_send.send_reset(h2::Reason::CANCEL);
    connector.dropped.notified().await;
    while resources.snapshot().streams.active == 2 {
        tokio::task::yield_now().await;
    }
    assert_eq!(resources.snapshot().streams.active, 1);
    assert!(!carrier.client.is_finished());
    assert!(!carrier.server.is_finished());
    drop(pending);
}
async fn verify_next(
    carrier: &mut Peer,
    next_target: &mut DuplexStream,
    resources: &ResourceScope,
) {
    let (accepted, accepted_send) = carrier.connect(READY_TARGET).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(resources.snapshot().streams.active, 2);
    let mut tunnel = H2MultiStream::new(accepted_send, accepted.into_body());
    tunnel.write_all(b"request").await.unwrap();
    tunnel.shutdown().await.unwrap();

    let mut request = Vec::new();
    next_target.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    next_target.write_all(b"response").await.unwrap();
    next_target.shutdown().await.unwrap();

    let mut reply = Vec::new();
    tunnel.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"response");
}
#[tokio::test(start_paused = true)]
async fn stalled_fallback_releases_only_its_permit_and_keeps_connect_alive() {
    timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("page.txt"), b"page").unwrap();
        let (upstream, mut target) = tokio::io::duplex(64);
        let (config, selector, _) = connect_lifecycle_fixture(2, [upstream]);
        let resources = config.resources.clone();
        let mut peer = fallback_peer(config, selector, &dir).await;
        let mut tunnel = fallback_tunnel(&mut peer, &mut target).await;
        let mut body = begin_fallback(&mut peer, &resources).await;
        stall(&mut body, &resources).await;

        target.write_u8(b'R').await.unwrap();
        assert_eq!(tunnel.read_u8().await.unwrap(), b'R');
    })
    .await
    .expect("stalled fallback timed out without closing its sibling CONNECT");
}
async fn fallback_peer(
    config: NaiveConfig,
    selector: Arc<ClientProxySelector>,
    dir: &tempfile::TempDir,
) -> h2_test_peer::Peer {
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1);
    h2_test_peer::Peer::new(
        Arc::new(NaiveServiceConfig {
            resources: config.resources.clone(),
            peer: None,
            users: config.users,
            fallback_path: Some(dir.path().to_path_buf()),
            resolver: Arc::new(NoDns),
            proxy_selector: selector,
            udp_enabled: false,
            padding_enabled: false,
            slots: Arc::new(crate::resources::Budget::new(Some(2))),
        }),
        &builder,
    )
    .await
}
async fn fallback_tunnel(
    peer: &mut h2_test_peer::Peer,
    target: &mut DuplexStream,
) -> H2MultiStream {
    let connect = Request::builder()
        .method(Method::CONNECT)
        .uri(READY_TARGET)
        .header("proxy-authorization", "Basic dXNlcjpwYXNz")
        .body(())
        .unwrap();
    let (connected, send) = peer.request(connect, false).await;
    assert_eq!(connected.status(), StatusCode::OK);
    let mut tunnel = H2MultiStream::new(send, connected.into_body());
    target.write_u8(b'L').await.unwrap();
    assert_eq!(tunnel.read_u8().await.unwrap(), b'L');
    tunnel
}
async fn begin_fallback(
    peer: &mut h2_test_peer::Peer,
    resources: &ResourceScope,
) -> h2::RecvStream {
    let (response, _) = peer
        .request(
            Request::get("https://localhost/page.txt").body(()).unwrap(),
            true,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"p");
    assert_eq!(resources.snapshot().streams.active, 2);
    body
}
async fn stall(body: &mut h2::RecvStream, resources: &ResourceScope) {
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(futures::poll!(std::pin::pin!(body.data())).is_pending());
    body.flow_control().release_capacity(1).unwrap();
    assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"a");
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures::poll!(std::pin::pin!(body.data())).is_pending());
    tokio::time::advance(Duration::from_secs(59)).await;
    let error = body.data().await.unwrap().unwrap_err();
    assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
    assert_eq!(resources.snapshot().streams.active, 1);
}
