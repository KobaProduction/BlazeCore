use super::*;
#[derive(Debug)]
struct TestConnector {
    address: std::net::SocketAddr,
    blocked_write: Option<Arc<tokio::sync::Notify>>,
}

#[derive(Debug)]
struct BlockedWriter {
    stream: tokio::net::TcpStream,
    writing: Arc<tokio::sync::Notify>,
}

impl AsyncRead for BlockedWriter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for BlockedWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.writing.notify_one();
        std::task::Poll::Pending
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl crate::async_stream::AsyncPing for BlockedWriter {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(false))
    }
}
impl crate::async_stream::AsyncStream for BlockedWriter {}

#[async_trait::async_trait]
impl crate::tcp::socket_connector::SocketConnector for TestConnector {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        Ok(Box::new(BlockedWriter {
            stream: tokio::net::TcpStream::connect(self.address).await?,
            writing: self.blocked_write.as_ref().unwrap().clone(),
        }))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let stream = tokio::net::TcpStream::connect(self.address).await?;
        Ok(Box::new(VlessMessageStream::new(stream)))
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}
#[derive(Clone, Copy, Debug)]
enum Phase {
    Synack,
    EarlyData,
    Prefix,
    Copy,
    UdpSynack,
    UdpCopy,
    UdpShutdown,
}
use crate::client_proxy_chain::ClientChainGroup;
use crate::client_proxy_chain::ClientProxyChain;
use crate::client_proxy_selector::{ConnectAction, ConnectRule};
use crate::control::catalog::RuleDescription;
use crate::control::flows::{FlowContext, FlowRegistry};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
pub(super) async fn flows() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    use Phase::*;
    for (phase, drain) in [
        Synack,
        EarlyData,
        Prefix,
        Copy,
        UdpSynack,
        UdpCopy,
        UdpShutdown,
    ]
    .into_iter()
    .flat_map(|phase| [true, false].map(|drain| (phase, drain)))
    {
        timeout(Duration::from_secs(3), exercise(phase, drain, &resources))
            .await
            .unwrap_or_else(|error| panic!("{phase:?}, drain={drain}: {error}"));
    }
}

impl Phase {
    fn early(self) -> bool {
        matches!(self, Self::EarlyData)
    }
    fn prefix(self) -> bool {
        matches!(self, Self::Prefix)
    }
    fn established(self) -> bool {
        matches!(self, Self::Copy | Self::UdpCopy | Self::UdpShutdown)
    }
    fn udp(self) -> bool {
        matches!(self, Self::UdpSynack | Self::UdpCopy | Self::UdpShutdown)
    }
    fn during_shutdown(self) -> bool {
        matches!(self, Self::UdpShutdown)
    }
    fn full_ack(self) -> bool {
        self.early() || self.prefix() || self.established()
    }
}

struct Scenario {
    phase: Phase,
    registry: Arc<FlowRegistry>,
    listener: TcpListener,
    target: NetLocation,
    writing: Arc<Notify>,
}
impl Scenario {
    async fn new(phase: Phase) -> Self {
        let registry = Arc::new(FlowRegistry::default());
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let target = NetLocation::from_str(
            &format!("127.0.0.1:{}", listener.local_addr().unwrap().port()),
            None,
        )
        .unwrap();
        let writing = Arc::new(tokio::sync::Notify::new());
        Self {
            phase,
            registry,
            listener,
            target,
            writing,
        }
    }
    fn direct(&self) -> ClientProxyChain {
        let listener = &self.listener;
        let prefix = self.phase.prefix();
        let writing = &self.writing;
        crate::client_proxy_chain::ClientProxyChain::new(
            vec![crate::client_proxy_chain::InitialHopEntry::Direct(
                Arc::new(TestConnector {
                    address: std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        listener.local_addr().unwrap().port(),
                    )),
                    blocked_write: prefix.then(|| writing.clone()),
                }),
            )],
            Vec::new(),
        )
    }
    fn chain(
        &self,
        resolver: &Arc<dyn Resolver>,
        resources: &Arc<ResourceScope>,
    ) -> ClientProxyChain {
        if self.phase.udp() || self.phase.prefix() {
            return self.direct();
        }
        let target = &self.target;
        let client = if self.phase.early() {
            serde_json::from_value(serde_json::json!({
                "address": target.to_string(), "protocol": {"type":"http"},
            }))
            .unwrap()
        } else {
            crate::config::ClientConfig::default()
        };
        crate::tcp::chain_builder::try_build_client_proxy_chain(
            crate::option_util::OneOrSome::One(crate::config::ResolvedClientHop::Single(
                crate::config::test_support::client(client),
            )),
            resolver.clone(),
            resources,
        )
        .unwrap()
    }
    fn group(&self, chain: ClientProxyChain) -> ClientChainGroup {
        let registry = &self.registry;

        ClientChainGroup::new(vec![chain]).with_description(Some(Arc::new(RuleDescription {
            payload: "all".into(),
            proxy: "DIRECT".into(),
            context: Some(Arc::new(FlowContext {
                registry: registry.clone(),
                generation: 1,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "AnyTLS".into(),
            })),
        })))
    }
    fn selector(&self, group: ClientChainGroup) -> Arc<ClientProxySelector> {
        let prefix = self.phase.prefix();
        Arc::new(
            ClientProxySelector::new(vec![ConnectRule::new(
                if prefix {
                    vec![crate::address::NetLocationMask::from("sniff.example").unwrap()]
                } else {
                    vec![crate::address::NetLocationMask::ANY]
                },
                ConnectAction::new_allow(None, group),
            )])
            .with_sniff(prefix),
        )
    }
    fn session(&self, resources: &Arc<ResourceScope>) -> (Arc<AnyTlsSession>, DuplexStream) {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver);
        let group = self.group(self.chain(&resolver, resources));
        let selector = self.selector(group);
        let (transport, peer) = duplex(if self.phase.full_ack() { 8192 } else { 1 });
        let session = forwarding_session(transport, resolver, selector, false, resources);
        session.peer_version.store(2, Ordering::Relaxed);
        while session.io.outgoing_tx.capacity() > 0 {
            session
                .io
                .outgoing_tx
                .try_send((2, Bytes::from_static(b"queued")))
                .unwrap();
        }
        (session, peer)
    }
    fn stream(&self, session: &AnyTlsSession) -> (mpsc::Sender<Bytes>, AnyTlsStream) {
        let (sender, receiver) = mpsc::channel(1);
        self.queue_upload(&sender);
        let stream = AnyTlsStream::new(
            1,
            receiver,
            session.io.outgoing_tx.clone(),
            session.is_closed.clone(),
        );
        (sender, stream)
    }
    fn queue_upload(&self, sender: &mpsc::Sender<Bytes>) {
        if self.phase.prefix() {
            sender
                .try_send(Bytes::from(crate::sniff::tests::hello(
                    &rustls::version::TLS13,
                    true,
                )))
                .unwrap();
        } else if !self.phase.established() {
            sender
                .try_send(Bytes::from_static(b"queued upload"))
                .unwrap();
        }
    }
    fn start(
        &self,
        session: &Arc<AnyTlsSession>,
        stream: AnyTlsStream,
    ) -> JoinHandle<io::Result<()>> {
        let target = self.target.clone();
        let udp = self.phase.udp();
        let handler = session.clone();
        tokio::spawn(async move {
            if udp {
                handler.handle_uot_v2_connect(stream, target).await
            } else {
                handler.handle_tcp_forward(stream, target).await
            }
        })
    }
    async fn prepare(&self, peer: &mut DuplexStream, egress: &mut TcpStream) -> [u8; 7] {
        if self.phase.early() {
            respond(egress).await;
        }
        let mut header = [0; 7];
        let initial = self.initial();
        peer.read_exact(&mut header[..initial]).await.unwrap();
        self.check_setup().await;
        if self.phase.established() {
            self.download(egress).await;
        }
        tokio::task::yield_now().await;
        header
    }
    fn initial(&self) -> usize {
        if self.phase.full_ack() { 7 } else { 1 }
    }
    async fn check_setup(&self) {
        let registry = &self.registry;
        let writing = &self.writing;
        if self.phase.prefix() {
            writing.notified().await;
            assert_eq!(
                registry.snapshot(0).connections[0].metadata.sniff_host,
                "sniff.example"
            );
        }
        if self.phase.early() {
            assert_eq!(
                registry.snapshot(0).connections[0].download,
                8,
                "fixture must return early data before copying starts"
            );
        }
    }
    async fn download(&self, egress: &mut TcpStream) {
        let registry = &self.registry;
        let udp = self.phase.udp();
        if udp {
            egress.write_all(&8u16.to_be_bytes()).await.unwrap();
        }
        egress.write_all(b"download").await.unwrap();
        while registry.snapshot(0).connections[0].download == 0 {
            tokio::task::yield_now().await;
        }
    }

    async fn cancel(&self, sender: &mpsc::Sender<Bytes>, egress: &mut TcpStream) {
        let registry = &self.registry;
        if self.phase.during_shutdown() {
            sender.try_send(Bytes::new()).unwrap();
            assert_eq!(egress.read(&mut [0; 1]).await.unwrap(), 0);
        }
        registry.cancel_all();
        if self.phase.established() || self.phase.prefix() {
            sender
                .try_send(Bytes::from_static(b"queued upload"))
                .unwrap();
        }
        self.assert_released(egress, sender).await;
    }
    async fn assert_released(&self, egress: &mut TcpStream, sender: &mpsc::Sender<Bytes>) {
        let registry = &self.registry;
        timeout(Duration::from_millis(100), async {
            while !registry.snapshot(0).connections.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(egress.read(&mut [0; 1]).await.unwrap(), 0);
        timeout(Duration::from_millis(100), sender.closed())
            .await
            .unwrap();
    }
}
async fn respond(egress: &mut TcpStream) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(egress.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"CONNECT "));
    egress
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\ngreeting")
        .await
        .unwrap();
}

async fn exercise(phase: Phase, drain: bool, resources: &Arc<ResourceScope>) {
    let scenario = Scenario::new(phase).await;
    let (session, mut peer) = scenario.session(resources);
    let (sender, stream) = scenario.stream(&session);
    let forwarding = scenario.start(&session, stream);
    let (mut egress, _) = scenario.listener.accept().await.unwrap();
    let mut header = scenario.prepare(&mut peer, &mut egress).await;
    scenario.cancel(&sender, &mut egress).await;
    assert!(!forwarding.is_finished(), "{phase:?}, drain={drain}");
    let initial = scenario.initial();
    peer.read_exact(&mut header[initial..]).await.unwrap();
    let expected = Frame::control(Command::SynAck, 1).encode();
    assert_eq!(header.as_slice(), expected.as_ref());
    if drain {
        drain_fin(&session).await;
    }
    finish(forwarding, phase).await;
    check_sibling(&session, &mut peer).await;
}
async fn drain_fin(session: &AnyTlsSession) {
    let mut outgoing = session.io.outgoing_rx.lock().await;
    loop {
        let (id, data) = outgoing.recv().await.unwrap();
        if id == 1 {
            assert!(
                data.is_empty(),
                "cancelled stream must queue FIN after SYNACK"
            );
            break;
        }
        assert_eq!((id, data), (2, Bytes::from_static(b"queued")));
    }
    drop(outgoing);
}

async fn finish(forwarding: JoinHandle<io::Result<()>>, phase: Phase) {
    let result = timeout(Duration::from_secs(1), forwarding)
        .await
        .unwrap()
        .unwrap();
    if phase.during_shutdown() {
        result.unwrap();
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }
}
async fn check_sibling(session: &AnyTlsSession, peer: &mut DuplexStream) {
    let mut header = [0; 7];
    let (result, read) = tokio::join!(session.send_synack(2, None), peer.read_exact(&mut header));
    result.unwrap();
    read.unwrap();
    assert_eq!(
        header.as_slice(),
        Frame::control(Command::SynAck, 2).encode().as_ref()
    );
    assert!(!session.is_closed());
}
