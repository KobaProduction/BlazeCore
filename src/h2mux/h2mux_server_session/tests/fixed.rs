use super::*;
type Exchange = (DuplexStream, oneshot::Receiver<()>);
struct TestFixedUdpSetup {
    destination: NetLocation,
    source: SocketAddr,
    resolver: Arc<dyn Resolver>,
    exchange: parking_lot::Mutex<Option<Exchange>>,
}

#[async_trait::async_trait]
impl FixedUdpSetup for TestFixedUdpSetup {
    async fn setup(
        &self,
        inbound: &mut dyn FixedInbound,
        resolver: &Arc<dyn Resolver>,
        request: FixedRequest,
    ) -> Result<FixedSetup, FixedError> {
        assert!(Arc::ptr_eq(resolver, &self.resolver));
        assert_eq!(request.source, Some(self.source));
        assert_eq!(request.destination, self.destination);
        assert_eq!(request.early_action, EarlyAction::Acknowledge);
        assert_eq!(request.deadlines, DeadlineProfile::RouteAndAcquire);
        let (outbound, ack_seen) = self.exchange.lock().take().expect("one fixed UDP setup");
        inbound.early_action(request.early_action).await.unwrap();
        ack_seen.await.unwrap();
        capture(inbound).await;
        Ok(FixedSetup {
            outbound: UdpSetup {
                stream: Box::new(VlessMessageStream::new(outbound)),
                reply_identity: request.destination,
                disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
            },
            reply: ReplyCheckpoint::Committed,
            initial_flush_done: true,
        })
    }
}
async fn capture(inbound: &mut dyn FixedInbound) {
    inbound.ready_for_route();
    let PeekRead::Read { bytes, .. } = inbound.capture(FIRST_DATAGRAM_PEEK).await.unwrap() else {
        panic!("the fixed route should inspect the first datagram");
    };
    assert_eq!(&*bytes, b"data");
    inbound.replay(Some(bytes));
}
const FIRST: &[u8; 6] = b"\x00\x04data";
pub(super) async fn acknowledge() {
    timeout(Duration::from_secs(5), async {
        let resources = limited();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let source = "198.51.100.7:24000".parse().unwrap();
        let destination = NetLocation::from_str("192.0.2.10:5353", None).unwrap();
        let (outbound, mut target) = tokio::io::duplex(256);
        let (ack_seen, ack) = oneshot::channel();
        let routes = routes(source, &resolver, &destination, (outbound, ack));
        let (mut tunnel, server) = Tunnel::open(routes, resolver, &resources, source).await;
        let mut peer = tunnel.start(preread(destination)).await;
        ack_seen.send(()).unwrap();
        exchange(&mut target, &mut peer).await;
        abort(server, &resources).await;
        expect_eof(&mut target).await;
        released(&resources).await;
    })
    .await
    .expect("H2MUX fixed UDP should ACK, relay both frames, and release the cancelled stream");
}
async fn expect_eof(target: &mut DuplexStream) {
    let mut trailing = Vec::new();
    target.read_to_end(&mut trailing).await.unwrap();
    assert!(
        trailing.is_empty(),
        "extra datagrams after the second message"
    );
}
fn routes(
    source: SocketAddr,
    resolver: &Arc<dyn Resolver>,
    destination: &NetLocation,
    exchange: Exchange,
) -> H2MuxRoutes {
    let mut routes = H2MuxRoutes::new(Arc::new(ClientProxySelector::new(Vec::new())));
    routes.fixed_udp = FixedUdpIngress::new(Arc::new(TestFixedUdpSetup {
        destination: destination.clone(),
        source,
        resolver: resolver.clone(),
        exchange: parking_lot::Mutex::new(Some(exchange)),
    }));
    routes
}
fn preread(destination: NetLocation) -> Bytes {
    let mut initial = StreamRequest::udp(destination, false).encode().unwrap();
    initial.extend_from_slice(FIRST);
    Bytes::from(initial)
}
async fn exchange(target: &mut DuplexStream, peer: &mut H2MuxStream) {
    let mut forwarded = [0; 6];
    target.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(&forwarded, FIRST);
    let reply = b"\x00\x05reply";
    target.write_all(reply).await.unwrap();
    let mut response = [0; 7];
    peer.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, reply);

    let next = b"\x00\x04next";
    peer.write_all(next).await.unwrap();
    peer.flush().await.unwrap();
    target.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(&forwarded, next, "the preread datagram was replayed twice");
}
