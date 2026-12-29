//! A provider owns a live binding. The registry outlives every peer and its keys.
use crate::traffic::{Counters, Registry, query::Dimensions};
use std::sync::{Arc, OnceLock};

#[derive(Debug)]
pub(super) struct PeerMeter {
    registry: Arc<Registry>,
    pub key: Dimensions,
    counters: OnceLock<Option<Arc<Counters>>>,
}

#[cfg(feature = "wireguard")]
impl gotatun::noise::PeerTraffic for PeerMeter {
    fn record(&self, received: usize, sent: usize) {
        PeerMeter::record(self, received, sent);
    }
}

impl PeerMeter {
    pub fn new(registry: Arc<Registry>, key: Dimensions) -> Arc<Self> {
        Arc::new(Self {
            registry,
            key,
            counters: OnceLock::new(),
        })
    }

    pub fn record(&self, rx: usize, tx: usize) {
        if rx | tx == 0 {
            return;
        }
        // Lazy registration keeps rejected batches and unactivated candidates invisible.
        let row = self
            .counters
            .get_or_init(|| self.registry.counters(self.key.clone()));
        if let Some(row) = row {
            row.record(rx, tx);
        }
    }
}
