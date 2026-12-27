use super::*;
use crate::address::Address;
use crate::async_stream::{AsyncSessionMessageStream, test_streams::FlushGatedStream};
use crate::resolver::NativeResolver;
use crate::resources::ResourceScope;
use crate::routing::ingress::{
    UdpSetup,
    fixed::{
        DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
        FixedUdpIngress, FixedUdpSetup,
    },
    session::{SessionUdpIngress, SessionUdpSetup},
};
use std::time::Duration;
use std::{future::poll_fn, net::SocketAddr, pin::Pin};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tokio_util::task::AbortOnDropHandle;

const USER_ID: &str = "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4";

fn handler(fallback: Option<NetLocation>) -> VlessTcpServerHandler {
    VlessTcpServerHandler::new(
        USER_ID,
        false,
        (
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(NativeResolver::new()),
        ),
        fallback,
        VlessSecurity {
            encryption: None,
            vision: false,
        },
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
}

#[test]
fn debug_omits_the_bearer_user_identity() {
    let handler = handler(None);
    let debug = format!("{handler:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains(USER_ID));
    assert!(!debug.contains(&format!("{:?}", parse_uuid(USER_ID).unwrap())));
}

fn probes() -> [(&'static str, Vec<u8>); 2] {
    let mut wrong_user = vec![0];
    wrong_user.extend_from_slice(&[0x42; 16]);
    wrong_user.extend_from_slice(&[0, 1, 0, 80, 1, 127, 0, 0, 1]);
    wrong_user.extend_from_slice(b"payload after the header");
    [
        ("wrong user id", wrong_user),
        (
            "non-VLESS version",
            b"GET / HTTP/1.1\r\nHost: front.example\r\n\r\n".to_vec(),
        ),
    ]
}

#[tokio::test]
async fn h2mux_response_is_flushed_before_session_handoff() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (server_io, mut client) = tokio::io::duplex(4096);
        let request = mux_request();
        client.write_all(&request).await.unwrap();

        let setup = handler(None)
            .setup_server_stream(Box::new(FlushGatedStream::new(server_io)))
            .await
            .unwrap();
        assert!(matches!(setup, TcpServerSetupResult::Session(_)));
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, SERVER_RESPONSE_HEADER);
    })
    .await
    .unwrap();
}
fn mux_request() -> Vec<u8> {
    let mut request = vec![0];
    request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
    request.extend_from_slice(&[0, COMMAND_TCP]);
    request.extend_from_slice(&MUX_DESTINATION_PORT.to_be_bytes());
    request.extend_from_slice(&[2, MUX_DESTINATION_HOST.len() as u8]);
    request.extend_from_slice(MUX_DESTINATION_HOST.as_bytes());
    request
}
#[derive(Debug)]
struct TestFixedUdpSetup {
    resolver: Arc<dyn Resolver>,
    source: SocketAddr,
    outbound: parking_lot::Mutex<Option<DuplexStream>>,
}

#[async_trait::async_trait]
impl FixedUdpSetup for TestFixedUdpSetup {
    async fn setup(
        &self,
        _: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError> {
        assert!(Arc::ptr_eq(resolver, &self.resolver));
        assert_eq!(request.source, Some(self.source));
        assert_eq!(request.destination.to_string(), "192.0.2.10:5353");
        assert_eq!(request.early_action, EarlyAction::Flush);
        assert_eq!(request.deadlines, DeadlineProfile::WholeSetup);
        let outbound = self.outbound.lock().take().expect("one fixed UDP setup");
        Ok(FixedSetup {
            outbound: UdpSetup {
                stream: Box::new(VlessMessageStream::new(outbound)),
                reply_identity: request.destination,
                disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
            },
            reply: Default::default(),
            initial_flush_done: false,
        })
    }
}

#[derive(Debug)]
struct FlushBufferedResponse(VlessTcpServerHandler);

#[async_trait::async_trait]
impl TcpServerHandler for FlushBufferedResponse {
    async fn setup_server_stream(
        &self,
        inbound: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut setup = self.0.setup_server_stream(inbound).await?;
        // Match the outer TLS/REALITY handoff from the plain VLESS handler.
        setup.set_need_initial_flush(true);
        Ok(setup)
    }
}

use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;
fn udp_server(routes: VlessRoutes, resources: &Arc<ResourceScope>) -> VlessTcpServerHandler {
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    );
    VlessTcpServerHandler::for_runtime(
        VlessUsers::single(USER_ID).unwrap(),
        true,
        (routes, Arc::new(NativeResolver::new())),
        None,
        no_encryption(),
        &factory,
    )
    .unwrap()
}

fn no_encryption() -> VlessSecurity {
    VlessSecurity {
        encryption: None,
        vision: false,
    }
}
fn fixed_routes(
    resolver: Arc<dyn Resolver>,
    source: SocketAddr,
    outbound: DuplexStream,
) -> VlessRoutes {
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    VlessRoutes {
        session_udp: SessionUdpIngress::new(selector.clone()),
        selector,
        fixed_udp: FixedUdpIngress::new(Arc::new(TestFixedUdpSetup {
            resolver,
            source,
            outbound: parking_lot::Mutex::new(Some(outbound)),
        })),
    }
}
async fn fixed_client(client: &mut DuplexStream, first_datagram: &[u8]) {
    let mut request = vec![0];
    request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
    request.extend_from_slice(&[0, 2, 0x14, 0xe9, 1, 192, 0, 2, 10]);
    request.extend_from_slice(first_datagram);
    client.write_all(&request).await.unwrap();
}
async fn exchange(mut client: DuplexStream, mut target: DuplexStream, first_datagram: &[u8]) {
    let mut ack = [0; 2];
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0, 0]);

    let mut forwarded = [0; 6];
    target.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(&forwarded, first_datagram);
    let reply = b"\x00\x05reply";
    target.write_all(reply).await.unwrap();
    let mut framed = [0; 7];
    client.read_exact(&mut framed).await.unwrap();
    assert_eq!(&framed, reply);

    client.shutdown().await.unwrap();
    target.shutdown().await.unwrap();
    let mut remaining = Vec::new();
    target.read_to_end(&mut remaining).await.unwrap();
    assert!(remaining.is_empty(), "first datagram was replayed twice");
}
#[tokio::test]
async fn command_two_flushes_ack_and_relays_preread_datagram_with_runtime_context() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (server, mut client) = tokio::io::duplex(256);
    let (outbound, target) = tokio::io::duplex(256);
    let (source, resolver, handler) = fixed_handler(outbound, &resources);
    let first_datagram = b"\x00\x04data";
    fixed_client(&mut client, first_datagram).await;
    let driver = crate::tcp::tcp_server::process_stream(
        FlushGatedStream::new(server).with_peer_addr(source),
        Arc::new(FlushBufferedResponse(handler)),
        resolver,
        &resources,
    );
    let exchange = exchange(client, target, first_datagram);
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(driver, exchange)
    })
    .await
    .expect("command 2 did not flush the ACK or complete the datagram exchange");
    result.unwrap();
}

fn fixed_handler(
    outbound: DuplexStream,
    resources: &Arc<ResourceScope>,
) -> (SocketAddr, Arc<dyn Resolver>, VlessTcpServerHandler) {
    let source = "198.51.100.7:24000".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let routes = fixed_routes(resolver.clone(), source, outbound);
    let handler = udp_server(routes, resources);
    (source, resolver, handler)
}

struct TestSessionUdpSetup {
    source: SocketAddr,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
    ack_read: Notify,
    drained: Notify,
    lifetime: parking_lot::Mutex<Option<oneshot::Sender<()>>>,
}

#[async_trait::async_trait]
impl SessionUdpSetup for TestSessionUdpSetup {
    async fn run(
        self: Arc<Self>,
        mut stream: Box<dyn AsyncSessionMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<()> {
        assert_eq!(stream.peer_addr(), Some(self.source));
        assert!(Arc::ptr_eq(&resolver, &self.resolver));
        assert!(Arc::ptr_eq(resources, &self.resources));
        assert!(need_initial_flush);
        let lifetime = self.lifetime.lock().take().expect("one XUDP relay");

        self.exchange(stream.as_mut()).await?;
        // Stays owned by the TCP driver until the driver is cancelled.
        let result = std::future::pending().await;
        drop(lifetime);
        result
    }
}
impl TestSessionUdpSetup {
    async fn exchange(&self, stream: &mut dyn AsyncSessionMessageStream) -> std::io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;
        let mut bytes = [0; 32];
        let mut packet = ReadBuf::new(&mut bytes);
        let (route, target) =
            poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx, &mut packet)).await?;
        assert_eq!(target.to_string(), "192.0.2.10:5353");
        assert_eq!(packet.filled(), b"data");

        self.ack_read.notified().await;
        self.reply(stream, route).await?;
        packet.clear();
        let error = poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx, &mut packet))
            .await
            .expect_err("first datagram was delivered twice");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        self.drained.notify_one();
        Ok(())
    }
    async fn reply(
        &self,
        stream: &mut dyn AsyncSessionMessageStream,
        route: crate::async_stream::MessageSessionId,
    ) -> std::io::Result<()> {
        let reply_source = NetLocation::from_str("198.51.100.40:9999", None).unwrap();
        poll_fn(|cx| {
            Pin::new(&mut *stream).poll_write_session_message(cx, route, b"reply", &reply_source)
        })
        .await?;
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;
        Ok(())
    }
    fn create() -> (Arc<Self>, oneshot::Receiver<()>) {
        let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
            max_streams: Some(1),
            ..Default::default()
        });
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let source = "198.51.100.7:24000".parse().unwrap();
        let (lifetime, dropped) = oneshot::channel();
        let setup = Arc::new(TestSessionUdpSetup {
            source,
            resolver,
            resources,
            ack_read: Notify::new(),
            drained: Notify::new(),
            lifetime: parking_lot::Mutex::new(Some(lifetime)),
        });
        (setup, dropped)
    }
    fn handler(self: &Arc<Self>, handler_resources: &Arc<ResourceScope>) -> VlessTcpServerHandler {
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let routes = VlessRoutes {
            fixed_udp: FixedUdpIngress::new(selector.clone()),
            selector,
            session_udp: SessionUdpIngress::new(self.clone()),
        };
        udp_server(routes, handler_resources)
    }
    fn driver(
        self: &Arc<Self>,
        server: DuplexStream,
        handler: VlessTcpServerHandler,
    ) -> AbortOnDropHandle<std::io::Result<()>> {
        let resolver = self.resolver.clone();
        let source = self.source;
        let driver_resources = self.resources.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            crate::tcp::tcp_server::process_stream(
                FlushGatedStream::new(server).with_peer_addr(source),
                Arc::new(FlushBufferedResponse(handler)),
                resolver,
                &driver_resources,
            )
            .await
        }))
    }
    async fn read_mux(&self, client: &mut DuplexStream) {
        let mut ack = [0; 2];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [0, 0]);
        self.ack_read.notify_one();
        let mut reply = [0; 21];
        client.read_exact(&mut reply).await.unwrap();
        // Keep status and the original wire session 0x1234 and destination 192.0.2.10:5353.
        assert_eq!(
            &reply,
            b"\x00\x0c\x12\x34\x02\x01\x02\x14\xe9\x01\xc0\x00\x02\x0a\x00\x05reply"
        );

        client.shutdown().await.unwrap();
        self.drained.notified().await;
    }
}
async fn new_mux() -> (DuplexStream, DuplexStream) {
    // The complete VLESS request and a New UDP frame fit in the parser's first read.
    let (server, mut client) = tokio::io::duplex(256);
    let mut request = vec![0];
    request.extend_from_slice(&parse_uuid(USER_ID).unwrap());
    request.extend_from_slice(&[0, COMMAND_MUX]);
    request
        .extend_from_slice(b"\x00\x0c\x12\x34\x01\x01\x02\x14\xe9\x01\xc0\x00\x02\x0a\x00\x04data");
    client.write_all(&request).await.unwrap();
    (server, client)
}
#[tokio::test]
async fn command_mux_preserves_the_first_xudp_datagram_and_owns_its_relay() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (setup, dropped) = TestSessionUdpSetup::create();
        let handler_resources = crate::resources::test_support::new_scope(Default::default());
        let handler = setup.handler(&handler_resources);
        let (server, mut client) = new_mux().await;
        let driver = setup.driver(server, handler);
        setup.read_mux(&mut client).await;
        assert!(!driver.is_finished());
        assert_eq!(setup.resources.snapshot().streams.active, 1);

        driver.abort();
        assert!(driver.await.unwrap_err().is_cancelled());
        assert!(dropped.await.is_err());
        assert_eq!(setup.resources.snapshot().streams.active, 0);
        let mut remaining = Vec::new();
        client.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
    })
    .await
    .expect("VLESS MUX did not complete or release its relay after cancellation");
}

#[tokio::test]
async fn failed_authentication_relays_every_byte_to_the_fallback() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (name, probe) in probes() {
            forward(name, probe).await;
        }
    })
    .await
    .unwrap();
}
async fn forward(name: &str, probe: Vec<u8>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = NetLocation::new(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        listener.local_addr().unwrap().port(),
    );
    let (server_io, mut client) = tokio::io::duplex(4096);
    client.write_all(&probe).await.unwrap();
    let setup = handler(Some(fallback))
        .setup_server_stream(Box::new(server_io))
        .await
        .unwrap();
    let TcpServerSetupResult::Session(session) = setup else {
        panic!("{name}: expected a fallback session");
    };
    let session = tokio::spawn(session);
    let (mut origin, _) = listener.accept().await.unwrap();
    transfer(name, &probe, &mut origin, &mut client).await;
    session.await.unwrap();
}
async fn transfer(
    name: &str,
    probe: &[u8],
    origin: &mut tokio::net::TcpStream,
    client: &mut DuplexStream,
) {
    let mut forwarded = vec![0; probe.len()];
    origin.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(forwarded, probe, "{name}");
    client.write_all(b" and later bytes").await.unwrap();
    let mut later = [0; 16];
    origin.read_exact(&mut later).await.unwrap();
    assert_eq!(&later, b" and later bytes", "{name}");

    origin.write_all(b"camouflage reply").await.unwrap();
    origin.shutdown().await.unwrap();
    let mut reply = [0; 16];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"camouflage reply", "{name}");
    client.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0, "{name}");
}
#[tokio::test]
async fn failed_authentication_without_a_fallback_is_an_error() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (name, probe) in probes() {
            let (server_io, mut client) = tokio::io::duplex(4096);
            client.write_all(&probe).await.unwrap();
            assert!(
                handler(None)
                    .setup_server_stream(Box::new(server_io))
                    .await
                    .is_err(),
                "{name}"
            );
        }
    })
    .await
    .unwrap();
}
