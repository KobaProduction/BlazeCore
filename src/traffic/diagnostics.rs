//! Live diagnostics belong to the same runtime as the accounting registry.
//! Only the consumer formats JSON. No packet data or credential material is retained.
use super::query::Dimensions;
use log::Level;
use std::sync::Arc;
use std::time::Instant;

mod subscribers;
pub(crate) use subscribers::{Feed, Hub, SampleGate};

impl Hub {
    pub fn emit(&self, context: Arc<Context>, level: Level, data: Data) {
        let event = Event {
            time: chrono::Utc::now(),
            elapsed_ms: context.start.elapsed().as_millis(),
            context,
            level,
            data,
        };
        self.distribute(Arc::new(event));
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
    pub fn registered(
        attempt: Option<Arc<Self>>,
        id: &str,
        key: &Dimensions,
        generation: u64,
    ) -> Arc<Self> {
        match attempt {
            Some(original) if original.identity == *key => original,
            Some(original) => Arc::new(Self {
                start: original.start,
                identity: key.clone(),
                generation: Some(generation),
                trace_id: original.trace_id.clone(),
            }),
            None => Self::new(id, key.clone(), Some(generation)),
        }
    }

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

impl Event {
    // UUID v4 has the variant bit set in its low half. Reserve the low
    // three bits within a trace to distinguish its child spans.
    pub fn span(&self) -> (String, Option<&str>) {
        let root = &self.context.trace_id[16..];
        let child = match &self.data {
            Data::RouteSelected { .. } => 1,
            Data::SetupTimings { .. } => 2,
            Data::DialFailed { .. } => 3,
            Data::Transfer { .. } => 4,
            Data::PeerTransfer { .. } | Data::FlowClosed { .. } => return (root.to_owned(), None),
        };
        let number = u64::from_str_radix(root, 16).expect("internal UUID");
        (format!("{:016x}", number ^ child), Some(root))
    }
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
        close_reason: &'static str,
    },
    DialFailed {
        network: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        detected_protocol: Option<&'static str>,
        error_kind: String,
        phase: &'static str,
        chain: Vec<String>,
        #[serde(skip)]
        destination: Option<Box<Destination>>,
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
    pub process: Option<String>,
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
