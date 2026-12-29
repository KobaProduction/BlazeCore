//! A provider owns a live binding. The registry outlives every peer and its keys.
use crate::atomic::AtomicU64;
use crate::traffic::diagnostics::{Context, Data, sampled};
use crate::traffic::{Counters, Registry, query::Dimensions};
use std::sync::{Arc, OnceLock, atomic::Ordering};

#[derive(Debug)]
pub(super) struct PeerMeter {
    registry: Arc<Registry>,
    pub key: Dimensions,
    counters: OnceLock<Option<Arc<Counters>>>,
    trace: OnceLock<Arc<Context>>,
    samples: AtomicU64,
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
            trace: OnceLock::new(),
            samples: AtomicU64::new(0),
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
        if self.registry.diagnostics.sampling() {
            self.sample(rx, tx);
        }
    }

    fn sample(&self, uplink_bytes: usize, downlink_bytes: usize) {
        let sequence = self.samples.fetch_add(1, Ordering::Relaxed) + 1;
        if !sampled(sequence) {
            return;
        }
        let trace = self.trace.get_or_init(|| {
            Context::new(&crate::uuid_util::generate_uuid(), self.key.clone(), None)
        });
        let data = Data::PeerTransfer {
            sequence,
            uplink_bytes,
            downlink_bytes,
        };
        self.registry
            .diagnostics
            .emit(trace.clone(), log::Level::Trace, data);
    }
}
