use super::*;
use crate::{config::GlobalLimits, tcp::carrier_dialer::RouteNetwork};

#[derive(Debug)]
struct Versioned {
    inner: Arc<Dialer>,
    key: RouteKey,
    network: RouteNetwork,
}

impl Versioned {
    fn capture(inner: &Arc<Dialer>, resources: &ResourceScope) -> Arc<Self> {
        let network = RouteNetwork::capture(resources.network_revision());
        Arc::new(Self {
            inner: inner.clone(),
            key: RouteKey(vec![42, network.epoch() as usize]),
            network,
        })
    }
}

#[async_trait::async_trait]
impl CarrierDialer for Versioned {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }

    fn network(&self) -> Option<RouteNetwork> {
        Some(self.network.clone())
    }

    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!()
    }

    async fn open_quic(&self) -> io::Result<QuicCarrier> {
        self.inner.open_quic().await
    }
}

const CAP: usize = 1 << 20;

#[tokio::test]
async fn idle_generations_release_the_only_quic_reservation_across_repeated_changes() {
    timeout(Duration::from_secs(22), reconnect()).await.unwrap();
}

async fn reconnect() {
    let resources = crate::resources::test_support::new_scope(GlobalLimits {
        quic_memory_bytes: Some(CAP),
        ..GlobalLimits::default()
    });
    resources.network_revision().monitor_started();
    let (server, dialer) = endpoints_in(&resources, CAP);
    let (_peer, mut connections) = accepting(server, 3);
    let pool = Pool::default();
    let mut peers = Vec::new();
    for _ in 0..3 {
        let route = Versioned::capture(&dialer, &resources);
        let generation = pool.get(route, &protocol(), true).await.unwrap();
        let peer = connections.recv().await.unwrap();
        assert_eq!(resources.snapshot().quic_buffer_bytes.active, CAP);
        exercise_lease(&resources, generation, &peer).await;
        peers.push(peer);
    }
    wait_released(&resources, peers).await;
}

async fn wait_released(resources: &ResourceScope, peers: Vec<quinn::Connection>) {
    while resources.snapshot().quic_buffer_bytes.active != 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for peer in peers {
        peer.closed().await;
    }
}

async fn exercise_lease(
    resources: &ResourceScope,
    generation: Arc<Generation>,
    peer: &quinn::Connection,
) {
    let weak = Arc::downgrade(&generation);
    let mut lease = Association::new(generation, target()).unwrap().unwrap();
    resources.network_revision().advance();
    tokio::task::yield_now().await;
    deliver(peer, &mut lease, b"old").await;
    drop(lease);
    while weak.upgrade().is_some() {
        tokio::task::yield_now().await;
    }
}
