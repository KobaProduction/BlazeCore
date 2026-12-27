use super::*;
struct TestAddressedUdpSetup {
    source: SocketAddr,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
    drained: Notify,
    lifetime: parking_lot::Mutex<Option<oneshot::Sender<()>>>,
}

#[async_trait::async_trait]
impl TargetedUdpSetup for TestAddressedUdpSetup {
    async fn run(
        self: Arc<Self>,
        mut stream: Box<dyn AsyncTargetedMessageStream>,
        resolver: Arc<dyn Resolver>,
        need_initial_flush: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        assert!(!need_initial_flush);
        assert!(Arc::ptr_eq(&resolver, &self.resolver));
        assert!(Arc::ptr_eq(resources, &self.resources));
        assert_eq!(stream.peer_addr(), Some(self.source));
        let lifetime = self
            .lifetime
            .lock()
            .take()
            .expect("one addressed UDP relay");
        exchange(&mut *stream).await?;
        self.drained.notify_one();

        let result = std::future::pending().await;
        drop(lifetime);
        result
    }
}
async fn exchange(stream: &mut dyn AsyncTargetedMessageStream) -> io::Result<()> {
    let mut bytes = [0; 32];
    let mut packet = ReadBuf::new(&mut bytes);
    for (target, request, source, reply) in ADDRESSED_PACKETS {
        packet.clear();
        let destination =
            poll_fn(|cx| Pin::new(&mut *stream).poll_read_targeted_message(cx, &mut packet))
                .await?;
        assert_eq!(destination, NetLocation::from_str(target, None).unwrap());
        assert_eq!(packet.filled(), request);

        let source = NetLocation::from_str(source, None).unwrap();
        poll_fn(|cx| Pin::new(&mut *stream).poll_write_sourced_message(cx, reply, &source)).await?;
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;
    }
    eof(stream, &mut packet).await
}
async fn eof(
    stream: &mut dyn AsyncTargetedMessageStream,
    packet: &mut ReadBuf<'_>,
) -> io::Result<()> {
    packet.clear();
    let destination =
        poll_fn(|cx| Pin::new(&mut *stream).poll_read_targeted_message(cx, packet)).await?;
    assert_eq!(destination, NetLocation::UNSPECIFIED);
    assert!(
        packet.filled().is_empty(),
        "an addressed packet was delivered twice"
    );
    Ok(())
}
pub(super) async fn preserve() {
    timeout(Duration::from_secs(5), async {
        let resources = limited();
        let (setup, dropped) = router(&resources);
        let routes = routes(&setup);
        let (mut tunnel, server) =
            Tunnel::open(routes, setup.resolver.clone(), &resources, setup.source).await;
        let mut peer = tunnel.start(preread()).await;
        send_packets(&mut peer).await;
        peer.shutdown().await.unwrap();
        setup.drained.notified().await;
        abort(server, &resources).await;
        assert!(dropped.await.is_err());
        released(&resources).await;
    })
    .await
    .expect("H2MUX addressed UDP should preserve both packets and release its relay");
}
fn router(resources: &Arc<ResourceScope>) -> (Arc<TestAddressedUdpSetup>, oneshot::Receiver<()>) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let source = "198.51.100.7:24000".parse().unwrap();
    let (lifetime, dropped) = oneshot::channel();
    let setup = Arc::new(TestAddressedUdpSetup {
        source,
        resolver: resolver.clone(),
        resources: resources.clone(),
        drained: Notify::new(),
        lifetime: parking_lot::Mutex::new(Some(lifetime)),
    });
    (setup, dropped)
}
fn routes(setup: &Arc<TestAddressedUdpSetup>) -> H2MuxRoutes {
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    H2MuxRoutes {
        fixed_udp: FixedUdpIngress::new(selector.clone()),
        selector,
        targeted_udp: TargetedUdpIngress::new(setup.clone()),
    }
}
fn preread() -> Bytes {
    let header_target = NetLocation::from_str("203.0.113.7:9", None).unwrap();
    let mut initial = StreamRequest::udp(header_target, true).encode().unwrap();
    let (first_target, first_request, _, _) = ADDRESSED_PACKETS[0];
    initial.extend(PacketMode::Socks.packet(
        &NetLocation::from_str(first_target, None).unwrap(),
        first_request,
    ));
    Bytes::from(initial)
}
async fn send_packets(peer: &mut H2MuxStream) {
    for (index, (target, request, source, reply)) in ADDRESSED_PACKETS.into_iter().enumerate() {
        if index != 0 {
            let target = NetLocation::from_str(target, None).unwrap();
            peer.write_all(&PacketMode::Socks.packet(&target, request))
                .await
                .unwrap();
            peer.flush().await.unwrap();
        }
        let source = NetLocation::from_str(source, None).unwrap();
        let expected = PacketMode::Socks.packet(&source, reply);
        let mut bytes = vec![0; expected.len()];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, expected);
    }
}
