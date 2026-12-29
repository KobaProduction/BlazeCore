use super::{Context, Dimensions, Event};
use log::{Level, LevelFilter};
use parking_lot::RwLock;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::broadcast;

#[derive(Debug, Default)]
pub(crate) struct Hub {
    sinks: RwLock<Vec<Arc<Sink>>>,
    interest: [AtomicUsize; 6],
    revision: AtomicUsize,
}

#[derive(Debug)]
struct Sink {
    tx: broadcast::Sender<Arc<Event>>,
    level: LevelFilter,
    filter: Dimensions,
    trace: Option<String>,
    detailed: bool,
}

impl Sink {
    fn accepts(&self, level: Level, key: &Dimensions, trace: &str) -> bool {
        level <= self.level
            && key.matches(&self.filter)
            && self.trace.as_deref().is_none_or(|id| id == trace)
    }
}

pub(crate) struct Feed {
    pub rx: broadcast::Receiver<Arc<Event>>,
    hub: Arc<Hub>,
    sink: Arc<Sink>,
}

impl Hub {
    pub fn subscribe(
        self: &Arc<Self>,
        level: LevelFilter,
        filter: Dimensions,
        trace: Option<String>,
        detailed: bool,
    ) -> Feed {
        let (tx, rx) = broadcast::channel(512);
        let sink = Arc::new(Sink {
            tx,
            level,
            filter,
            trace,
            detailed,
        });
        self.sinks.write().push(sink.clone());
        for count in &self.interest[..=level as usize] {
            count.fetch_add(1, Ordering::Release);
        }
        // Readers cache the interest check until this revision changes.
        self.revision.fetch_add(2, Ordering::Release);
        Feed {
            rx,
            hub: self.clone(),
            sink,
        }
    }

    pub fn enabled(&self, level: Level) -> bool {
        self.interest[level as usize].load(Ordering::Acquire) != 0
    }

    pub fn sampling(&self) -> bool {
        self.enabled(Level::Trace)
    }

    /// An exact trace filter can only select a trace that already exists.
    pub fn starts_trace(&self, level: Level, key: &Dimensions) -> bool {
        self.enabled(level)
            && self.sinks.read().iter().any(|sink| {
                sink.trace.is_none() && level <= sink.level && key.matches(&sink.filter)
            })
    }

    pub fn interested(&self, level: Level, key: &Dimensions, trace: &str) -> bool {
        self.enabled(level)
            && self
                .sinks
                .read()
                .iter()
                .any(|sink| sink.accepts(level, key, trace))
    }

    pub fn detailed(&self, level: Level, context: &Context) -> bool {
        self.sinks
            .read()
            .iter()
            .any(|sink| sink.detailed && sink.accepts(level, &context.identity, &context.trace_id))
    }

    pub(super) fn distribute(&self, event: Arc<Event>) {
        let context = &event.context;
        for sink in self.sinks.read().iter() {
            if sink.accepts(event.level, &context.identity, &context.trace_id) {
                let _ = sink.tx.send(event.clone());
            }
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.hub
            .sinks
            .write()
            .retain(|sink| !Arc::ptr_eq(sink, &self.sink));
        for count in &self.hub.interest[..=self.sink.level as usize] {
            count.fetch_sub(1, Ordering::Release);
        }
        self.hub.revision.fetch_add(2, Ordering::Release);
    }
}

/// A flow or peer keeps its immutable identity for its lifetime.
/// Re-evaluate the trace filter only when the subscriber set changes.
#[derive(Debug, Default)]
pub(crate) struct SampleGate(AtomicUsize);

impl SampleGate {
    pub fn allows(&self, hub: &Hub, context: &Context) -> bool {
        self.check(hub, || {
            hub.interested(Level::Trace, &context.identity, &context.trace_id)
        })
    }

    pub fn check(&self, hub: &Hub, interested: impl FnOnce() -> bool) -> bool {
        let revision = hub.revision.load(Ordering::Acquire);
        let state = self.0.load(Ordering::Relaxed);
        if state & !1 == revision {
            return state & 1 == 1;
        }
        let enabled = interested();
        self.0
            .store(revision | usize::from(enabled), Ordering::Relaxed);
        enabled
    }
}
