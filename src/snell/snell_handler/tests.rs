use super::*;
use crate::async_stream::{AsyncTargetedMessageStream, test_streams::FlushGatedStream};
use crate::resolver::NativeResolver;
use crate::resources::ResourceScope;
use crate::routing::ingress::targeted::{TargetedUdpIngress, TargetedUdpSetup};
use parking_lot::Mutex;
use std::{future::poll_fn, io, net::SocketAddr, time::Duration};
use tokio::sync::{Notify, oneshot};
use tokio_util::task::AbortOnDropHandle;

const DESTINATION: &str = "192.0.2.10:5353";

struct TestTargetedUdpSetup {
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
    source: SocketAddr,
    received: Notify,
    lifetime: Mutex<Option<oneshot::Sender<()>>>,
}

#[async_trait]
impl TargetedUdpSetup for TestTargetedUdpSetup {
    async fn run(
        self: Arc<Self>,
        mut stream: Box<dyn AsyncTargetedMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        assert!(need_initial_flush, "Snell UDP_READY is still buffered");
        assert!(Arc::ptr_eq(&resolver, &self.resolver));
        assert!(Arc::ptr_eq(resources, &self.resources));
        assert_eq!(stream.peer_addr(), Some(self.source));
        let lifetime = self.lifetime.lock().take().expect("one targeted relay");

        read_first(&mut stream).await?;
        self.received.notify_one();
        let result = std::future::pending().await;
        drop(lifetime);
        result
    }
}
async fn read_first(stream: &mut Box<dyn AsyncTargetedMessageStream>) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut **stream).poll_flush_message(cx)).await?;
    let mut bytes = [0; 32];
    let mut packet = ReadBuf::new(&mut bytes);
    let destination =
        poll_fn(|cx| Pin::new(&mut **stream).poll_read_targeted_message(cx, &mut packet)).await?;
    assert_eq!(
        destination,
        NetLocation::from_str(DESTINATION, None).unwrap()
    );
    assert_eq!(packet.filled(), b"first datagram");
    Ok(())
}
#[tokio::test]
async fn udp_ready_flushes_through_targeted_ingress() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (setup, dropped) = setup();
        let cipher = ShadowsocksCipher::try_from("aes-256-gcm").unwrap();
        let (client, server) = tokio::io::duplex(4096);
        let driver = driver(&setup, cipher, server);
        let client = send(cipher, client).await;
        let resources = &setup.resources;
        setup.received.notified().await;
        assert_eq!(resources.snapshot().streams.active, 1);
        assert!(!driver.is_finished());

        driver.abort();
        assert!(driver.await.unwrap_err().is_cancelled());
        assert!(dropped.await.is_err());
        assert_eq!(resources.snapshot().streams.active, 0);
        drop(client);
    })
    .await
    .expect("Snell UDP_READY must flush and the driver must own targeted routing");
}
fn setup() -> (Arc<TestTargetedUdpSetup>, oneshot::Receiver<()>) {
    let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        max_streams: Some(1),
        ..Default::default()
    });

    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let source = "198.51.100.7:24000".parse().unwrap();
    let (lifetime, dropped) = oneshot::channel();
    let setup = Arc::new(TestTargetedUdpSetup {
        resolver: resolver.clone(),
        resources: resources.clone(),
        source,
        received: Notify::new(),
        lifetime: Mutex::new(Some(lifetime)),
    });
    (setup, dropped)
}
fn handler(cipher: ShadowsocksCipher, setup: &Arc<TestTargetedUdpSetup>) -> SnellServerHandler {
    let handler_resources = crate::resources::test_support::new_scope(Default::default());
    SnellServerHandler::new(
        cipher,
        "test password",
        true,
        (
            Arc::new(ClientProxySelector::new(Vec::new())),
            TargetedUdpIngress::new(setup.clone()),
        ),
        Arc::new(NativeResolver::new()),
        &handler_resources,
    )
}
fn driver(
    setup: &Arc<TestTargetedUdpSetup>,
    cipher: ShadowsocksCipher,
    server: tokio::io::DuplexStream,
) -> AbortOnDropHandle<io::Result<()>> {
    let handler = handler(cipher, setup);
    let source = setup.source;
    let resolver = setup.resolver.clone();
    let driver_resources = setup.resources.clone();
    AbortOnDropHandle::new(tokio::spawn(async move {
        crate::tcp::tcp_server::process_stream(
            FlushGatedStream::new(server).with_peer_addr(source),
            Arc::new(handler),
            resolver,
            &driver_resources,
        )
        .await
    }))
}
async fn send(
    cipher: ShadowsocksCipher,
    client: tokio::io::DuplexStream,
) -> Box<dyn AsyncMessageStream> {
    let client_handler = SnellClientHandler::new(cipher, "test password", true);
    let destination = NetLocation::from_str(DESTINATION, None).unwrap();
    // The real client won't return until it reads the encrypted UDP_READY response.
    let mut client = client_handler
        .setup_client_udp_bidirectional(Box::new(client), destination.into())
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, b"first datagram"))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
        .await
        .unwrap();
    client
}
