//! A provider owns a live binding. The registry outlives every peer and its keys.
use crate::atomic::AtomicU64;
use crate::traffic::diagnostics::{Context, Data, SampleGate, sampled};
use crate::traffic::{Counters, Registry, query::Dimensions};
use std::sync::{Arc, OnceLock, atomic::Ordering};

#[derive(Debug)]
pub(super) struct PeerMeter {
    registry: Arc<Registry>,
    pub key: Arc<crate::ip_stack::packet::PeerLease>,
    gate: SampleGate,
    reservation: OnceLock<Option<crate::traffic::Reservation>>,
    counters: OnceLock<Arc<Counters>>,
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
            key: Arc::new(crate::ip_stack::packet::PeerLease {
                dimensions: key,
                retired: Default::default(),
            }),
            gate: SampleGate::default(),
            reservation: OnceLock::new(),
            counters: OnceLock::new(),
            trace: OnceLock::new(),
            samples: AtomicU64::new(0),
        })
    }

    pub(super) fn reserve(&self) -> Result<(), super::live::Error> {
        if self.reservation.get().is_none() {
            let claim = self
                .registry
                .reserve(&self.key.dimensions)
                .map_err(|_| super::live::Error::Capacity)?;
            let _ = self.reservation.set(claim);
        }
        Ok(())
    }

    pub fn record(&self, rx: usize, tx: usize) {
        if rx | tx == 0 {
            return;
        }
        // Lazy registration keeps rejected batches and unactivated candidates invisible.
        if let Some(row) = self.row() {
            row.record(rx, tx);
        }
        if self.registry.diagnostics.sampling() {
            self.sample(rx, tx);
        }
    }

    fn row(&self) -> Option<&Arc<Counters>> {
        if let Some(row) = self.counters.get() {
            return Some(row);
        }
        let row = self.registry.counters(self.key.dimensions.clone())?;
        Some(self.counters.get_or_init(|| row))
    }

    fn context(&self) -> &Arc<Context> {
        self.trace.get_or_init(|| {
            Context::new(
                &crate::uuid_util::generate_uuid(),
                self.key.dimensions.clone(),
                None,
            )
        })
    }

    fn sample(&self, uplink_bytes: usize, downlink_bytes: usize) {
        let hub = &self.registry.diagnostics;
        if !self.gate.check(hub, || match self.trace.get() {
            Some(trace) => hub.interested(log::Level::Trace, &self.key.dimensions, &trace.trace_id),
            None => hub.starts_trace(log::Level::Trace, &self.key.dimensions),
        }) {
            return;
        }
        let sequence = self.samples.fetch_add(1, Ordering::Relaxed) + 1;
        if !sampled(sequence) {
            return;
        }
        let data = Data::PeerTransfer {
            sequence,
            uplink_bytes,
            downlink_bytes,
        };
        hub.emit(self.context().clone(), log::Level::Trace, data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::LevelFilter;

    #[test]
    fn unrelated_trace_does_not_create_peer_context() {
        let registry = Arc::new(Registry::default());
        let peer = PeerMeter::new(registry.clone(), Dimensions::default());
        let hub = &registry.diagnostics;
        let filter = Dimensions {
            peer_id: Some("other".into()),
            ..Default::default()
        };
        let _other = hub.subscribe(LevelFilter::Trace, filter, None, false);
        peer.record(4, 0);
        assert!(peer.trace.get().is_none());
        let mut feed = hub.subscribe(LevelFilter::Trace, Dimensions::default(), None, false);
        peer.record(12, 0);
        assert!(peer.trace.get().is_some());
        assert!(feed.rx.try_recv().is_ok());
    }
}
