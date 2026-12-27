use super::*;
type Peer = VlessMessageStream<DuplexStream>;
type Peers = HashMap<SocketAddr, (usize, Peer)>;
struct Fixture {
    sender: Sender,
    receiver: Receiver,
    released: oneshot::Receiver<()>,
    connections: Connections,
    targets: [SocketAddr; 2],
    peers: Peers,
    drops: Arc<AtomicU64>,
    network: NetworkRevision,
}
impl Fixture {
    async fn new() -> Self {
        let (chain, mut connections) = carrier(2, false);
        let targets = test_targets();
        let (drops, network) = Self::monitoring();
        let config = settings("test", chain, drops.clone(), network.clone());
        let (sender, receiver, released) =
            start(config, [targets[0], targets[0], targets[1]].into_iter());
        assert_eq!(sender.destinations.len(), 2);
        let peers = initial_peers(&mut connections).await;
        Self {
            sender,
            receiver,
            released,
            connections,
            targets,
            peers,
            drops,
            network,
        }
    }

    fn monitoring() -> (Arc<AtomicU64>, NetworkRevision) {
        let drops = Arc::new(AtomicU64::new(0));
        let network = NetworkRevision::default();
        network.monitor_started();
        (drops, network)
    }
    async fn round_trip(&mut self) {
        for &target in self.targets.iter() {
            let (_, peer) = self.peers.get_mut(&target).unwrap();
            for length in [1, 148, 1408] {
                let payload = vec![length as u8; length];
                self.sender.send_to(&payload, target).unwrap();
                assert_eq!(read(peer).await, payload);
                write(peer, &payload).await;
                let (datagram, source) = self.receiver.recv_datagram().await.unwrap();
                assert_eq!(source, target);
                assert_eq!(datagram, payload);
            }
        }
        assert!(
            self.connections.try_recv().is_err(),
            "carrier was redialed per packet"
        );
    }
    async fn check_capacity(&mut self) {
        let (_, peer) = self.peers.get_mut(&self.targets[0]).unwrap();
        write(peer, &[0; MAX_DATAGRAM + 1]).await;
        write(peer, b"after oversize").await;
        let (datagram, _) = self.receiver.recv_datagram().await.unwrap();
        assert_eq!(datagram.as_slice(), b"after oversize");
        assert_eq!(self.drops.load(Ordering::Relaxed), 1);

        for _ in 0..QUEUE_CAPACITY + 4 {
            write(peer, b"bounded receive").await;
        }
        tokio::task::yield_now().await;
        assert_eq!(self.receiver.incoming.len(), QUEUE_CAPACITY);
        assert!(self.drops.load(Ordering::Relaxed) > 1);
        while self.receiver.incoming.try_recv().is_ok() {}
    }
    async fn reconnect(&mut self) {
        self.network.advance();
        for _ in self.targets.iter() {
            let (index, target, stream) = self.connections.recv().await.unwrap();
            let (_, mut previous) = self
                .peers
                .insert(target, (index, VlessMessageStream::new(stream)))
                .unwrap();
            assert!(read(&mut previous).await.is_empty());
        }

        let (_, old_peer) = self.peers.remove(&self.targets[0]).unwrap();
        drop(old_peer);
        let (index, target, stream) = self.connections.recv().await.unwrap();
        assert_eq!(target, self.targets[0]);
        assert_eq!(index, 0); // The fifth association wraps the two-entry pool.
        self.peers
            .insert(target, (index, VlessMessageStream::new(stream)));
    }
    async fn check_isolation(&mut self) {
        for _ in 0..QUEUE_CAPACITY + 5 {
            self.sender
                .send_to(&[7; MAX_DATAGRAM], self.targets[1])
                .unwrap();
        }
        self.sender
            .send_to(b"independent peer", self.targets[0])
            .unwrap();
        assert_eq!(
            read(&mut self.peers.get_mut(&self.targets[0]).unwrap().1).await,
            b"independent peer"
        );
        assert!(self.drops.load(Ordering::Relaxed) > 1);
    }
    async fn release(mut self) {
        drop(self.receiver);
        self.released.await.unwrap();
        // Sender clones cannot keep carriers alive after the receiver is dropped.
        assert!(self.sender.destinations.values().all(|destination| {
            destination
                .lock()
                .as_ref()
                .is_none_or(|queue| queue.is_closed())
        }));
        assert!(
            read(&mut self.peers.get_mut(&self.targets[0]).unwrap().1)
                .await
                .is_empty()
        );
    }
}
fn test_targets() -> [SocketAddr; 2] {
    [
        "127.0.0.1:51820".parse().unwrap(),
        "[::1]:51821".parse().unwrap(),
    ]
}
async fn initial_peers(connections: &mut Connections) -> Peers {
    let mut peers = HashMap::new();
    for _ in 0..2 {
        let (index, target, stream) = connections.recv().await.unwrap();
        peers.insert(target, (index, VlessMessageStream::new(stream)));
    }
    peers
}
#[tokio::test]
async fn associations_preserve_messages_isolate_peers_reconnect_and_release() {
    timeout(Duration::from_secs(5), async {
        let mut fixture = Fixture::new().await;
        fixture.round_trip().await;
        fixture.check_capacity().await;
        fixture.reconnect().await;
        fixture.check_isolation().await;
        fixture.release().await;
    })
    .await
    .unwrap();
}
