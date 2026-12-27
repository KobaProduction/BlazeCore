//! Multi-output logging infrastructure.
//!
//! Provides `MultiLogger` which dispatches pre-formatted log lines to multiple
//! `LogWriter` destinations. Formats each record once into a thread-local buffer,
//! then passes the resulting `&str` to all writers.

use std::cell::Cell;
use std::io::Write;
use std::sync::Arc;

mod file;
pub use file::{FILE_LOG_FLUSH_TIMEOUT, FileLogStats, FileLogWriter};

use log::{Level, LevelFilter, Log, Metadata, Record};

static DEFAULT_LEVEL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn default_level() -> LevelFilter {
    let value = DEFAULT_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
    [
        LevelFilter::Off,
        LevelFilter::Error,
        LevelFilter::Warn,
        LevelFilter::Info,
        LevelFilter::Debug,
        LevelFilter::Trace,
    ][value]
        .min(log::STATIC_MAX_LEVEL)
}

/// Receives pre-formatted log lines. Implementations handle one output destination.
pub trait LogWriter: Send + Sync {
    /// Writes a pre-formatted log line. `formatted` does NOT include a trailing newline.
    fn write_log(&self, record: &Record, formatted: &str);
    fn flush(&self);
}

impl<T: LogWriter> LogWriter for Arc<T> {
    fn write_log(&self, record: &Record, formatted: &str) {
        (**self).write_log(record, formatted);
    }

    fn flush(&self) {
        (**self).flush();
    }
}

/// Writes to stderr with ASCII sanitization to prevent terminal escape sequences.
pub struct StderrWriter;

impl LogWriter for StderrWriter {
    fn write_log(&self, _record: &Record, formatted: &str) {
        let sanitized: String = formatted
            .chars()
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '?'
                }
            })
            .collect();
        let _ = writeln!(std::io::stderr(), "{sanitized}");
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

type FileLogSlot = std::sync::OnceLock<parking_lot::Mutex<Option<Arc<FileLogWriter>>>>;

/// Writes to a file that may be set after logger init (FFI use case).
// Used by iOS/Android FFI targets (ffi/ios.rs, ffi/android.rs).
#[allow(dead_code)]
pub struct DynamicFileLogWriter {
    file: &'static FileLogSlot,
}

// Used by iOS/Android FFI targets (ffi/ios.rs, ffi/android.rs).
#[allow(dead_code)]
impl DynamicFileLogWriter {
    pub fn new(file: &'static FileLogSlot) -> Self {
        Self { file }
    }
}

impl LogWriter for DynamicFileLogWriter {
    fn write_log(&self, record: &Record, formatted: &str) {
        let file = self.file.get().and_then(|slot| slot.lock().clone());
        if let Some(file) = file {
            file.write_log(record, formatted);
        }
    }

    fn flush(&self) {
        let file = self.file.get().and_then(|slot| slot.lock().clone());
        if let Some(file) = file {
            file.flush();
        }
    }
}

thread_local! {
    static FMT_BUF: Cell<String> = Cell::new(String::with_capacity(256));
}

/// A filter directive: optional target prefix + level.
/// When `name` is None, matches all targets (acts as the default level).
pub struct Directive {
    pub name: Option<String>,
    pub level: LevelFilter,
}

/// Dispatches formatted log lines to multiple `LogWriter` destinations.
/// Filters records using env_logger-compatible directive matching.
pub struct MultiLogger {
    writers: Vec<Box<dyn LogWriter>>,
    /// Sorted by name length ascending; walked in reverse for longest-prefix match.
    directives: Vec<Directive>,
}

impl MultiLogger {
    fn matches(&self, level: Level, target: &str) -> bool {
        for directive in self.directives.iter().rev() {
            match &directive.name {
                Some(name) if !target.starts_with(name.as_str()) => continue,
                _ => return level <= directive.level,
            }
        }
        false
    }
}

impl Log for MultiLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        self.matches(metadata.level(), metadata.target())
    }

    fn log(&self, record: &Record) {
        if !self.matches(record.level(), record.target()) {
            return;
        }

        FMT_BUF.with(|cell| {
            let mut buf = cell.take();
            buf.clear();

            format_record(&mut buf, record);

            for writer in &self.writers {
                writer.write_log(record, &buf);
            }

            return_buffer(cell, buf);
        });
    }

    fn flush(&self) {
        for writer in &self.writers {
            writer.flush();
        }
    }
}

fn return_buffer(cell: &Cell<String>, mut buf: String) {
    // Preserve existing sink formatting without retaining a huge record
    // on every async worker after an unusually large diagnostic.
    if buf.capacity() > 16 * 1024 {
        buf = String::with_capacity(256);
    }
    cell.set(buf);
}

/// Installs a `MultiLogger` as the global logger.
/// Directives are sorted by name length; `log::set_max_level` is set to the
/// maximum level across all directives so records reach our `log()` method.
pub fn init_multi_logger(
    writers: Vec<Box<dyn LogWriter>>,
    mut directives: Vec<Directive>,
) -> Result<(), log::SetLoggerError> {
    let default_level = directives
        .iter()
        .rev()
        .find(|directive| directive.name.is_none())
        .map_or(LevelFilter::Off, |directive| directive.level);
    directives.sort_by_key(|d| d.name.as_ref().map_or(0, |n| n.len()));
    let max_level = directives
        .iter()
        .map(|d| d.level)
        .max()
        .unwrap_or(LevelFilter::Off);
    let logger = MultiLogger {
        writers,
        directives,
    };
    log::set_boxed_logger(Box::new(logger))?;
    DEFAULT_LEVEL.store(default_level as usize, std::sync::atomic::Ordering::Relaxed);
    log::set_max_level(max_level);
    Ok(())
}

/// Parses a level string (case-insensitive). Returns `None` for unrecognized values.
pub fn parse_log_level(s: &str) -> Option<LevelFilter> {
    match s.to_lowercase().as_str() {
        "error" => Some(LevelFilter::Error),
        "warn" => Some(LevelFilter::Warn),
        "info" => Some(LevelFilter::Info),
        "debug" => Some(LevelFilter::Debug),
        "trace" => Some(LevelFilter::Trace),
        "off" => Some(LevelFilter::Off),
        _ => None,
    }
}

fn format_record(buf: &mut String, record: &Record<'_>) {
    use std::fmt::Write as FmtWrite;
    let timestamp = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f");
    let _ = write!(
        buf,
        "[{} {} {}] {}",
        timestamp,
        record.level(),
        record.target(),
        record.args()
    );
}
fn parse_directive(part: &str) -> Option<Directive> {
    let (name, level) = match part.trim().split_once('=') {
        Some((name, level)) => (Some(name.to_owned()), level),
        None => (None, part.trim()),
    };
    Some(Directive {
        name,
        level: parse_log_level(level)?,
    })
}
/// Parses a RUST_LOG-style directive string.
/// Examples: "info", "blazecore=info", "warn,blazecore=debug,quinn=error"
fn parse_directives(spec: &str) -> Vec<Directive> {
    let mut directives: Vec<_> = spec.split(',').filter_map(parse_directive).collect();
    if directives.is_empty() {
        directives.push(Directive {
            name: None,
            level: LevelFilter::Error,
        });
    }
    directives
}

/// Determines filter directives from (in priority order):
/// 1. `.blazecore-trace` / `.blazecore-debug` marker files next to the binary
/// 2. `RUST_LOG` environment variable (supports `target=level` syntax)
/// 3. Default: error only (matches env_logger)
pub fn resolve_directives() -> Vec<Directive> {
    if let Some(marker) = marker_directive() {
        return vec![marker];
    }

    if let Ok(val) = std::env::var("RUST_LOG") {
        return parse_directives(&val);
    }

    vec![Directive {
        name: None,
        level: LevelFilter::Error,
    }]
}
fn marker_directive() -> Option<Directive> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join(".blazecore-trace").exists() {
        eprintln!("Found marker file .blazecore-trace, setting log level to TRACE");
        return Some(Directive {
            name: None,
            level: LevelFilter::Trace,
        });
    }
    if dir.join(".blazecore-debug").exists() {
        eprintln!("Found marker file .blazecore-debug, setting log level to DEBUG");
        return Some(Directive {
            name: None,
            level: LevelFilter::Debug,
        });
    }
    None
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod test_capture {
    use std::cell::RefCell;
    use std::sync::Once;

    thread_local! {
        static RECORDS: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    struct Logger;

    impl log::Log for Logger {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &log::Record<'_>) {
            use std::fmt::Write;
            RECORDS.with(|records| {
                if let Some(output) = records.borrow_mut().as_mut() {
                    let _ = writeln!(output, "{}", record.args());
                }
            });
        }
        fn flush(&self) {}
    }

    pub struct Capture;

    impl Capture {
        pub fn new() -> Self {
            static INIT: Once = Once::new();
            INIT.call_once(|| {
                log::set_logger(&Logger).unwrap();
                log::set_max_level(log::LevelFilter::Trace);
            });
            RECORDS.with(|records| assert!(records.replace(Some(String::new())).is_none()));
            Self
        }

        pub fn finish(self) -> String {
            RECORDS.with(|records| records.take().unwrap())
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            RECORDS.with(|records| records.take());
        }
    }
}
