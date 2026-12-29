use super::{FlowContext, FlowEntry, FlowMetadata, registration};
use crate::atomic::AtomicU64;
use crate::traffic::diagnostics::{Context, Data, Destination, Hub, label, sampled};
use log::Level;
use std::sync::{Arc, atomic::Ordering};

#[derive(Debug)]
pub(super) struct Span {
    hub: Arc<Hub>,
    context: Arc<Context>,
    sequence: AtomicU64,
}

impl FlowContext {
    fn diagnostic_span(&self) -> Option<Box<Span>> {
        let registry = self.registry.traffic.get()?;
        if !registry.diagnostics.enabled(Level::Warn) {
            return None;
        }
        let access = crate::inbound_access::accounting();
        let key = registration::dimensions(self, access.as_deref(), registry);
        Some(Box::new(Span {
            hub: registry.diagnostics.clone(),
            context: Context::new(
                &crate::uuid_util::generate_uuid(),
                key,
                Some(self.generation),
            ),
            sequence: AtomicU64::new(0),
        }))
    }

    pub(crate) fn dial_failed(&self, network: &'static str, error: &std::io::Error) {
        if let Some(span) = self.diagnostic_span() {
            let error_kind = format!("{:?}", error.kind());
            span.hub.emit(
                span.context,
                Level::Warn,
                Data::DialFailed {
                    network,
                    error_kind,
                },
            );
        }
    }
}

impl Span {
    pub(super) fn open(
        hub: &Arc<Hub>,
        entry: &FlowEntry,
        key: &crate::traffic::query::Dimensions,
    ) -> Option<Box<Self>> {
        if !hub.enabled(Level::Info) {
            return None;
        }
        let span = Box::new(Self {
            hub: hub.clone(),
            context: Context::new(&entry.id, key.clone(), Some(entry.generation)),
            sequence: AtomicU64::new(0),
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
            destination: self.hub.detailed().then(|| destination(meta)),
        };
        self.hub.emit(self.context.clone(), Level::Info, data);
    }

    fn setup_timings(&self, entry: &FlowEntry) {
        if self.hub.enabled(Level::Debug)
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
        if !self.hub.sampling() || up | down == 0 {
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

    pub(super) fn close(&self, entry: &FlowEntry) {
        if !self.hub.enabled(Level::Info) {
            return;
        }
        let (uplink_bytes, downlink_bytes) = entry.counters.totals();
        self.hub.emit(
            self.context.clone(),
            Level::Info,
            Data::FlowClosed {
                uplink_bytes,
                downlink_bytes,
                cancelled: entry.cancel.is_cancelled(),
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
        process: label(&meta.process),
    })
}
