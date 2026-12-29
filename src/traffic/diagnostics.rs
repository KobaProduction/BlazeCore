//! Live diagnostics belong to the same runtime as the accounting registry.
//! Only the consumer formats JSON. No packet data or credential material is retained.
use super::query::Dimensions;
use log::Level;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;
use tokio::sync::broadcast;

#[derive(Debug)]
pub(crate) struct Hub {
    tx: broadcast::Sender<Arc<Event>>,
    interest: [AtomicUsize; 6],
    detailed: AtomicUsize,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(512).0,
            interest: Default::default(),
            detailed: AtomicUsize::new(0),
        }
    }
}

pub(crate) struct Feed {
    pub rx: broadcast::Receiver<Arc<Event>>,
    hub: Arc<Hub>,
    level: log::LevelFilter,
    detailed: bool,
}

impl Hub {
    pub fn subscribe(self: &Arc<Self>, level: log::LevelFilter, detailed: bool) -> Feed {
        let rx = self.tx.subscribe();
        for count in &self.interest[..=level as usize] {
            count.fetch_add(1, Ordering::Release);
        }
        self.detailed
            .fetch_add(usize::from(detailed), Ordering::Relaxed);

        Feed {
            rx,
            hub: self.clone(),
            level,
            detailed,
        }
    }

    pub fn enabled(&self, level: Level) -> bool {
        self.interest[level as usize].load(Ordering::Acquire) != 0
    }

    pub fn sampling(&self) -> bool {
        self.enabled(Level::Trace)
    }

    pub fn detailed(&self) -> bool {
        self.detailed.load(Ordering::Relaxed) != 0
    }

    pub fn emit(&self, context: Arc<Context>, level: Level, data: Data) {
        let event = Event {
            time: chrono::Utc::now(),
            elapsed_ms: context.start.elapsed().as_millis(),
            context,
            level,
            data,
        };
        let _ = self.tx.send(Arc::new(event));
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        for count in &self.hub.interest[..=self.level as usize] {
            count.fetch_sub(1, Ordering::Release);
        }
        self.hub
            .detailed
            .fetch_sub(usize::from(self.detailed), Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub(crate) struct Context {
    pub start: Instant,
    pub identity: Dimensions,
    pub generation: Option<u64>,
    pub trace_id: String,
}

impl Context {
    pub fn new(id: &str, identity: Dimensions, generation: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            identity,
            generation,
            trace_id: id.replace('-', ""),
            start: Instant::now(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Event {
    pub time: chrono::DateTime<chrono::Utc>,
    pub elapsed_ms: u128,
    pub context: Arc<Context>,
    pub level: Level,
    pub data: Data,
}

#[derive(Debug, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Data {
    RouteSelected {
        network: String,
        detected_protocol: String,
        dns_mode: String,
        chain: Vec<String>,
        #[serde(skip)]
        destination: Option<Box<Destination>>,
    },
    Transfer {
        sequence: u64,
        uplink_bytes: usize,
        downlink_bytes: usize,
    },
    PeerTransfer {
        sequence: u64,
        uplink_bytes: usize,
        downlink_bytes: usize,
    },
    SetupTimings {
        phases: Vec<PhaseTime>,
    },
    FlowClosed {
        uplink_bytes: u64,
        downlink_bytes: u64,
        cancelled: bool,
    },
    DialFailed {
        network: &'static str,
        error_kind: String,
    },
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct PhaseTime {
    pub phase: crate::control::connection_notes::Phase,
    pub elapsed_us: u64,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct Destination {
    pub ip: String,
    pub port: String,
    pub host: String,
    pub sniff_host: String,
    pub process: String,
}

pub(crate) fn label(value: &str) -> String {
    value[..value.floor_char_boundary(255)]
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

pub(crate) fn sampled(sequence: u64) -> bool {
    sequence <= 4 || sequence.is_power_of_two() || sequence.is_multiple_of(1024)
}
