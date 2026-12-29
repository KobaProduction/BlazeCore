use super::{FlowEntry, FlowMetadata};
use crate::atomic::AtomicU64;
use crate::traffic::diagnostics::{Context, Data, Destination, Hub, SampleGate, label, sampled};
use log::Level;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) struct Span {
    access: Option<Arc<crate::inbound_access::Attribution>>,
    gate: SampleGate,
    hub: Arc<Hub>,
    context: Arc<Context>,
    sequence: AtomicU64,
    setup_failed: AtomicBool,
    retirement: Option<tokio_util::sync::CancellationToken>,
}

impl std::fmt::Debug for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Span")
            .field("trace_id", &self.context.trace_id)
            .finish_non_exhaustive()
    }
}

impl FlowEntry {
    pub(crate) fn mark_setup_failed(&self) {
        if let Some(span) = &self.counters.span {
            span.setup_failed.store(true, Ordering::Release);
        }
    }
}

fn peer_retirement() -> Option<tokio_util::sync::CancellationToken> {
    #[cfg(all(
        any(unix, windows),
        any(test, feature = "flow-stack", not(target_os = "linux"))
    ))]
    if let Some(peer) = crate::wireguard::flow_peer().0 {
        return Some(peer.retired.clone());
    }
    None
}

impl Span {
    pub(super) fn open(
        hub: &Arc<Hub>,
        entry: &FlowEntry,
        key: &crate::traffic::query::Dimensions,
        attempt: Option<Arc<Context>>,
        access: Option<Arc<crate::inbound_access::Attribution>>,
    ) -> Option<Box<Self>> {
        let interested = match &attempt {
            Some(original) => hub.interested(Level::Info, key, &original.trace_id),
            None => hub.starts_trace(Level::Info, key),
        };
        if !interested {
            return None;
        }
        let context = Context::registered(attempt, &entry.id, key, entry.generation);
        let span = Box::new(Self {
            hub: hub.clone(),
            access,
            gate: SampleGate::default(),
            context,
            sequence: AtomicU64::new(0),
            setup_failed: AtomicBool::new(false),
            retirement: peer_retirement(),
        });
        span.route(entry);
        span.setup_timings(entry);
        Some(span)
    }

    fn route(&self, entry: &FlowEntry) {
        let meta = &entry.metadata;
        let data = Data::RouteSelected {
            network: label(&meta.network),
            detected_protocol: label(&meta.sniff_protocol),
            dns_mode: label(&meta.dns_mode),
            chain: entry
                .chains
                .iter()
                .take(8)
                .map(|name| label(name))
                .collect(),
            destination: self
                .hub
                .detailed(Level::Info, &self.context)
                .then(|| destination(meta)),
        };
        self.hub.emit(self.context.clone(), Level::Info, data);
    }

    fn setup_timings(&self, entry: &FlowEntry) {
        if self
            .hub
            .interested(Level::Debug, &self.context.identity, &self.context.trace_id)
            && let Some(notes) = &entry.notes
        {
            let phases = notes
                .snapshot()
                .iter()
                .map(|note| crate::traffic::diagnostics::PhaseTime {
                    phase: note.phase,
                    elapsed_us: note.elapsed_us,
                })
                .collect();
            self.hub.emit(
                self.context.clone(),
                Level::Debug,
                Data::SetupTimings { phases },
            );
        }
    }

    pub(super) fn transfer(&self, up: usize, down: usize) {
        if up | down == 0 || !self.gate.allows(&self.hub, &self.context) {
            return;
        }
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        if sampled(sequence) {
            self.hub.emit(
                self.context.clone(),
                Level::Trace,
                Data::Transfer {
                    sequence,
                    uplink_bytes: up,
                    downlink_bytes: down,
                },
            );
        }
    }

    fn cancellation(&self, entry: &FlowEntry) -> Option<&'static str> {
        if self
            .retirement
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            return Some("peer_retired");
        }
        self.access
            .as_ref()
            .and_then(|a| a.termination())
            .or_else(|| entry.cancel.is_cancelled().then_some("flow_cancelled"))
    }

    fn close_reason(&self, cancellation: Option<&'static str>) -> &'static str {
        if self.setup_failed.load(Ordering::Acquire) && cancellation.is_none() {
            "setup_failed"
        } else {
            cancellation.unwrap_or("closed")
        }
    }

    pub(super) fn close(&self, entry: &FlowEntry) {
        if !self.hub.enabled(Level::Info) {
            return;
        }
        let (uplink_bytes, downlink_bytes) = entry.counters.totals();
        let reason = self.cancellation(entry);
        self.hub.emit(
            self.context.clone(),
            Level::Info,
            Data::FlowClosed {
                uplink_bytes,
                downlink_bytes,
                cancelled: reason.is_some(),
                close_reason: self.close_reason(reason),
            },
        );
    }
}

fn destination(meta: &FlowMetadata) -> Box<Destination> {
    Box::new(Destination {
        ip: label(&meta.destination_ip),
        port: label(&meta.destination_port),
        host: label(&meta.host),
        sniff_host: label(&meta.sniff_host),
        process: (!meta.process.is_empty()).then(|| label(&meta.process)),
    })
}
