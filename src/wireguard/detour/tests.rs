use super::*;
use crate::{
    address::ResolvedLocation, async_stream::AsyncStream, client_proxy_chain::InitialHopEntry,
    resolver::NativeResolver, tcp::socket_connector::SocketConnector, vless::VlessMessageStream,
};
use tokio::io::{AsyncReadExt, DuplexStream};

#[derive(Debug)]
struct Socket {
    index: usize,
    opened: mpsc::UnboundedSender<(usize, SocketAddr, DuplexStream)>,
    hang: bool,
}

#[async_trait::async_trait]
impl SocketConnector for Socket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let target = target.location().to_socket_addr_nonblocking().unwrap();
        let (stream, peer) = tokio::io::duplex(16);
        self.opened.send((self.index, target, peer)).unwrap();
        if self.hang {
            std::future::pending::<()>().await;
        }
        Ok(Box::new(VlessMessageStream::new(stream)))
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

async fn write(stream: &mut dyn AsyncMessageStream, bytes: &[u8]) {
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, bytes))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
        .await
        .unwrap();
}

#[derive(Debug)]
struct FailingSocket(Arc<AtomicU64>);

#[async_trait::async_trait]
impl SocketConnector for FailingSocket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(io::ErrorKind::ConnectionRefused.into())
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

type Selection = Arc<crate::control::selection::SelectionView>;
fn lazy_selection() -> Selection {
    let mut selection = crate::control::selection::SelectionView::default();
    selection
        .automatic
        .insert(
            "carrier".into(),
            crate::config::UrlTestConfig {
                strategy: Default::default(),
                expected_status: None,
                fallback: None,
                url: "http://probe.invalid/".into(),
                interval: 10,
                timeout: 1000,
                tolerance: 50,
                lazy: true,
            },
            vec!["peer".into()],
        )
        .unwrap();
    Arc::new(selection)
}
fn failing_chain(selection: &Selection, attempts: Arc<AtomicU64>) -> Arc<ClientProxyChain> {
    Arc::new(ClientProxyChain::fixed(
        InitialHopEntry::Direct(Arc::new(FailingSocket(attempts))),
        vec![],
        vec![Some(crate::control::catalog::MemberOrigin {
            name: Arc::from("peer"),
            path: vec![("carrier".into(), "peer".into())],
            selection: selection.clone(),
        })],
    ))
}
fn settings(
    name: &str,
    chain: Arc<ClientProxyChain>,
    drops: Arc<AtomicU64>,
    network: NetworkRevision,
) -> Settings {
    Settings {
        name: name.into(),
        chain,
        resolver: Arc::new(NativeResolver::new()),
        drops,
        network,
    }
}

#[tokio::test(start_paused = true)]
async fn url_test_idle_reconnects_do_not_activate_lazy_groups() {
    let selection = lazy_selection();
    let attempts = Arc::new(AtomicU64::new(0));
    let chain = failing_chain(&selection, attempts.clone());
    assert_idle(&selection, chain.clone(), &attempts).await;
    check_demand(&selection, chain).await;
}
async fn assert_idle(selection: &Selection, chain: Arc<ClientProxyChain>, attempts: &AtomicU64) {
    let group = &selection.automatic.0["carrier"];
    assert!(group.due_members(Instant::now()).is_some());
    let config = settings("idle", chain, Arc::default(), NetworkRevision::default());
    let target = "127.0.0.1:51820".parse().unwrap();
    let (_sender, receiver, released) = start(config, [target].into_iter());
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    assert!(attempts.load(Ordering::Relaxed) > 1);
    assert!(group.due_members(Instant::now()).is_none());
    drop(receiver);
    released.await.unwrap();
}
async fn check_demand(selection: &Selection, chain: Arc<ClientProxyChain>) {
    let stack = crate::ip_stack::driver::PacketStack::new(
        vec!["10.0.0.2".parse().unwrap()],
        1420,
        false,
        Default::default(),
    )
    .unwrap();
    let connector =
        |carrier| crate::wireguard::flow::test_active_connector(stack.handle.clone(), carrier);
    let outer = connector(chain);
    let nested = connector(Arc::new(ClientProxyChain::new(
        vec![InitialHopEntry::Wireguard(outer)],
        vec![],
    )));
    check_nested(selection, nested).await;
}
async fn check_nested(selection: &Selection, nested: Arc<dyn SocketConnector>) {
    let group = &selection.automatic.0["carrier"];
    for udp in [false, true] {
        for background in [true, false] {
            let connect = connect_once(&nested, udp);
            if background {
                crate::control::url_test::BACKGROUND
                    .scope((), connect)
                    .await;
            } else {
                connect.await;
            }
            assert_eq!(group.due_members(Instant::now()).is_some(), !background);
            tokio::time::advance(Duration::from_secs(11)).await;
        }
    }
}
async fn connect_once(nested: &Arc<dyn SocketConnector>, udp: bool) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let target: ResolvedLocation =
        NetLocation::from_ip_addr("10.0.0.1".parse().unwrap(), 80).into();
    if udp {
        let attempt = nested.connect_udp_bidirectional(&resolver, target.clone());
        tokio::pin!(attempt);
        let _ = futures::poll!(&mut attempt);
    } else {
        let attempt = nested.connect(&resolver, &target);
        tokio::pin!(attempt);
        let _ = futures::poll!(&mut attempt);
    }
}
async fn read(stream: &mut dyn AsyncMessageStream) -> Vec<u8> {
    let mut bytes = vec![0; 65536];
    let mut buffer = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buffer))
        .await
        .unwrap();
    buffer.filled().to_vec()
}

#[tokio::test]
async fn bounded_queues_drop_offline_oversize_and_unknown_targets() {
    let target = "127.0.0.1:51820".parse().unwrap();
    let (outgoing, mut queue) = mpsc::channel(QUEUE_CAPACITY);
    let destination = Arc::new(Mutex::new(None));
    let drops = Arc::new(AtomicU64::new(0));
    let sender = Sender {
        destinations: Arc::new(HashMap::from([(target, destination.clone())])),
        drops: drops.clone(),
    };
    sender.send_to(b"offline", target).unwrap();
    assert!(queue.try_recv().is_err());
    *destination.lock() = Some(outgoing);
    sender.send_to(&[0; MAX_DATAGRAM + 1], target).unwrap();
    for _ in 0..QUEUE_CAPACITY + 1 {
        sender.send_to(b"packet", target).unwrap();
    }
    assert_eq!(queue.len(), QUEUE_CAPACITY);
    assert_eq!(drops.load(Ordering::Relaxed), 3);
    assert_unknown_target(&sender);
}
fn assert_unknown_target(sender: &Sender) {
    assert!(
        sender
            .send_to(b"unknown", "127.0.0.1:9".parse().unwrap())
            .is_err()
    );
}

#[test]
fn disconnected_queue_cannot_receive_or_replay_packets() {
    let target = "127.0.0.1:51820".parse().unwrap();
    let (old_sender, mut old_queue) = mpsc::channel(QUEUE_CAPACITY);
    let destination = Arc::new(Mutex::new(Some(old_sender)));
    let drops = Arc::new(AtomicU64::new(0));
    let sender = Sender {
        destinations: Arc::new(HashMap::from([(target, destination.clone())])),
        drops: drops.clone(),
    };
    sender.send_to(b"old", target).unwrap();
    disconnect(&sender, &destination, target);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert_eq!(old_queue.try_recv().unwrap(), b"old");
    assert!(matches!(
        old_queue.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    assert_fresh_queue(&sender, &destination, target);
}
fn assert_fresh_queue(sender: &Sender, destination: &Destination, target: SocketAddr) {
    let (fresh_sender, mut fresh_queue) = mpsc::channel(QUEUE_CAPACITY);
    *destination.lock() = Some(fresh_sender);
    sender.send_to(b"fresh", target).unwrap();
    assert_eq!(fresh_queue.try_recv().unwrap(), b"fresh");
    assert!(fresh_queue.try_recv().is_err());
}
fn disconnect(sender: &Sender, destination: &Destination, target: SocketAddr) {
    let mut slot = destination.lock();
    let (started, ready) = std::sync::mpsc::channel();
    let concurrent_sender = sender.clone();
    let send = std::thread::spawn(move || {
        started.send(()).unwrap();
        concurrent_sender.send_to(b"offline", target).unwrap();
    });
    ready.recv().unwrap();
    slot.take();
    drop(slot);
    send.join().unwrap();
}

type Connections = mpsc::UnboundedReceiver<(usize, SocketAddr, DuplexStream)>;
fn carrier(count: usize, hang: bool) -> (Arc<ClientProxyChain>, Connections) {
    let (opened, connections) = mpsc::unbounded_channel();
    let chain = Arc::new(ClientProxyChain::new(
        (0..count)
            .map(|index| {
                InitialHopEntry::Direct(Arc::new(Socket {
                    index,
                    opened: opened.clone(),
                    hang,
                }))
            })
            .collect(),
        vec![],
    ));
    (chain, connections)
}
mod associations;
fn stalled(
    hang: bool,
    drops: Arc<AtomicU64>,
) -> (
    Sender,
    Receiver,
    oneshot::Receiver<()>,
    Connections,
    SocketAddr,
) {
    let (chain, connections) = carrier(1, hang);
    let target = "127.0.0.1:51820".parse().unwrap();
    let config = settings("timeout", chain, drops, NetworkRevision::default());
    let (sender, receiver, released) = start(config, [target].into_iter());
    (sender, receiver, released, connections, target)
}
#[tokio::test(start_paused = true)]
async fn stalled_connect_is_bounded_and_cancellation_joins_workers() {
    let (sender, receiver, released, mut connections, target) = stalled(true, Arc::default());
    let (_, _, mut first) = connections.recv().await.unwrap();
    tokio::time::advance(IO_TIMEOUT + MIN_BACKOFF).await;
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    let (_, _, mut second) = connections.recv().await.unwrap();
    assert!(sender.destinations[&target].lock().is_none());
    drop(receiver);
    released.await.unwrap();
    assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_write_reconnects_without_replaying_old_queue() {
    let drops = Arc::new(AtomicU64::new(0));
    let (sender, receiver, released, mut connections, target) = stalled(false, drops.clone());
    let (_, _, _blocked) = connections.recv().await.unwrap();
    for _ in 0..3 {
        sender.send_to(&[1; 1000], target).unwrap();
    }
    tokio::task::yield_now().await;
    tokio::time::advance(IO_TIMEOUT + MIN_BACKOFF).await;
    let (_, _, stream) = connections.recv().await.unwrap();
    let mut peer = VlessMessageStream::new(stream);
    assert_eq!(drops.load(Ordering::Relaxed), 3);
    sender.send_to(b"fresh", target).unwrap();
    assert_eq!(read(&mut peer).await, b"fresh");
    drop(receiver);
    released.await.unwrap();
}
