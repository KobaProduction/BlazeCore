use std::fmt::{self, Write};
use std::sync::{Arc, Weak};

use parking_lot::RwLock;
use tokio::sync::broadcast;

static SUBSCRIBER: RwLock<Option<Weak<LogHub>>> = RwLock::new(None);
// JSON escaping can expand each input byte sixfold; keep either DTO below 16 KiB.
const MAX_MESSAGE_BYTES: usize = 2600;

#[derive(Default)]
struct LogMessage {
    text: String,
    prefix_closed: bool,
}

impl Write for LogMessage {
    fn write_str(&mut self, fragment: &str) -> fmt::Result {
        if self.prefix_closed {
            return Ok(());
        }
        let length = self.text.len();
        let count = fragment.floor_char_boundary(MAX_MESSAGE_BYTES - length);
        let required = length + count;
        let capacity = self.text.capacity();
        if required > capacity {
            let target = capacity
                .saturating_mul(2)
                .clamp(required, MAX_MESSAGE_BYTES);
            self.text.reserve_exact(target - length);
        }
        self.text.push_str(&fragment[..count]);
        self.prefix_closed = count < fragment.len() || required == MAX_MESSAGE_BYTES;
        Ok(())
    }
}

fn format_message(args: fmt::Arguments<'_>) -> String {
    let mut message = LogMessage::default();
    message
        .write_fmt(args)
        .expect("formatting a log message failed");
    message.text
}

#[derive(Clone)]
pub struct LogEvent {
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub component: &'static str,
    pub line: Option<u32>,
    pub critical: bool,
    pub level: log::Level,
    pub time: String,
    pub message: String,
}

pub struct LogHub {
    pub sender: broadcast::Sender<LogEvent>,
    structured: RwLock<Vec<Weak<Sink>>>,
}

impl LogHub {
    pub fn new() -> Self {
        Self {
            sender: broadcast::channel(1024).0,
            structured: RwLock::default(),
        }
    }
    pub fn install(self: &Arc<Self>) {
        *SUBSCRIBER.write() = Some(Arc::downgrade(self));
    }
}

pub struct Sink {
    tx: broadcast::Sender<Arc<LogEvent>>,
    level: log::LevelFilter,
    critical: bool,
    prefix: Option<String>,
}

impl Sink {
    pub fn accepts(&self, level: log::Level, component: &str, critical: bool) -> bool {
        level <= self.level
            && (!self.critical || critical)
            && self
                .prefix
                .as_deref()
                .is_none_or(|prefix| component.starts_with(prefix))
    }
}

pub struct Records {
    pub filter: Arc<Sink>,
    pub rx: broadcast::Receiver<Arc<LogEvent>>,
}

impl LogHub {
    pub fn has_readers(&self) -> bool {
        self.sender.receiver_count() > 0
            || self
                .structured
                .read()
                .iter()
                .any(|sink| sink.strong_count() > 0)
    }

    pub fn subscribe(
        &self,
        level: log::LevelFilter,
        critical: bool,
        prefix: Option<String>,
    ) -> Records {
        let (tx, rx) = broadcast::channel(1024);
        let filter = Arc::new(Sink {
            tx,
            level,
            critical,
            prefix,
        });
        let mut sinks = self.structured.write();
        sinks.retain(|sink| sink.strong_count() > 0);
        sinks.push(Arc::downgrade(&filter));
        Records { filter, rx }
    }

    fn forward(&self, record: &log::Record) {
        let event = std::cell::LazyCell::new(|| Arc::new(log_event(record)));
        if self.sender.receiver_count() > 0 {
            let _ = self.sender.send((**event).clone());
        }
        let component = record.module_path_static().unwrap_or("external");
        let critical = record.target() == "blazecore::critical";
        // A Display implementation can re-enter the logger or subscribe.
        let sinks: Vec<_> = self
            .structured
            .read()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|sink| sink.accepts(record.level(), component, critical))
            .collect();
        for sink in sinks {
            let _ = sink.tx.send(Arc::clone(&event));
        }
    }
}

pub struct Writer;
impl crate::logging::LogWriter for Writer {
    fn write_log(&self, record: &log::Record, _: &str) {
        let Some(hub) = SUBSCRIBER.read().as_ref().and_then(Weak::upgrade) else {
            return;
        };
        hub.forward(record);
    }
    fn flush(&self) {}
}

fn log_event(record: &log::Record) -> LogEvent {
    LogEvent {
        trace_id: None,
        span_id: None,
        component: record.module_path_static().unwrap_or("external"),
        line: record.line(),
        critical: record.target() == "blazecore::critical",
        level: record.level(),
        time: chrono::Utc::now().to_rfc3339(),
        message: format_message(*record.args()),
    }
}

pub fn level_name(level: log::LevelFilter) -> &'static str {
    match level {
        log::LevelFilter::Off => "silent",
        log::LevelFilter::Error => "error",
        log::LevelFilter::Warn => "warning",
        log::LevelFilter::Info => "info",
        log::LevelFilter::Debug => "debug",
        log::LevelFilter::Trace => "trace",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn shutdown_detects_structured_and_legacy_readers() {
        let hub = LogHub::new();
        assert!(!hub.has_readers());
        let structured = hub.subscribe(log::LevelFilter::Error, true, None);
        assert!(hub.has_readers());
        drop(structured);
        assert!(!hub.has_readers());
        let legacy = hub.sender.subscribe();
        assert!(hub.has_readers());
        drop(legacy);
        assert!(!hub.has_readers());
    }

    #[test]
    fn control_log_formatting_keeps_only_the_initial_utf8_prefix() {
        struct Tail<'a>(&'a Cell<bool>);
        impl fmt::Display for Tail<'_> {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.set(true);
                formatter.write_str("trailing text")
            }
        }

        let tail_was_formatted = Cell::new(false);
        let prefix = "x".repeat(MAX_MESSAGE_BYTES - 1);
        let message = format_message(format_args!("{prefix}🦀{}", Tail(&tail_was_formatted)));

        assert_eq!(message, prefix);
        assert!(tail_was_formatted.get());
    }
}
