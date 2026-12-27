use crate::atomic::AtomicU64;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use super::LogWriter;

const MAX_RECORDS: usize = 256;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_RECORD_BYTES: usize = 16 * 1024;
pub const FILE_LOG_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Process-local sink identity and cumulative health counters. Pending bounds
/// include the record currently being written; no paths or record contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileLogStats {
    pub sink_id: u64,
    pub pending_records: usize,
    pub pending_bytes: usize,
    pub accepted_records: u64,
    pub written_records: u64,
    pub dropped_records: u64,
    pub truncated_records: u64,
    pub io_errors: u64,
}

struct State {
    queue: VecDeque<Box<str>>,
    stats: FileLogStats,
    closing: bool,
    finished: bool,
    flush_target: Option<u64>,
    flushed_through: Option<u64>,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

/// Dedicated blocking writer with drop-newest overload handling. Admission and
/// accounting share a mutex; escaping and filesystem I/O run outside it.
pub struct FileLogWriter {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Shared {
    fn new() -> Arc<Self> {
        static NEXT_SINK: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                stats: FileLogStats {
                    sink_id: NEXT_SINK.fetch_add(1, Ordering::Relaxed),
                    ..FileLogStats::default()
                },
                closing: false,
                finished: false,
                flush_target: None,
                flushed_through: None,
            }),
            changed: Condvar::new(),
        })
    }
}
impl State {
    fn flush_requested(&mut self, shutdown: bool) -> u64 {
        let target = self.stats.accepted_records;
        if shutdown {
            self.closing = true;
        }
        if self.flushed_through.is_none_or(|count| count < target) {
            self.flush_target = Some(self.flush_target.unwrap_or(0).max(target));
        }
        target
    }
    fn complete(&self, target: u64, shutdown: bool) -> io::Result<bool> {
        if self.stats.io_errors != 0 && (!shutdown || self.finished) {
            return Err(io::Error::other("file log worker failed"));
        }
        let completed = if shutdown {
            self.finished
        } else {
            self.flushed_through.is_some_and(|count| count >= target)
        };
        if !completed && self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file log worker closed before flush target",
            ));
        }
        Ok(completed)
    }
    fn check_time(&mut self, deadline: Instant, shutdown: bool) -> io::Result<()> {
        if Instant::now() >= deadline {
            if shutdown {
                discard_queue(self);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "file log deadline expired",
            ));
        }
        Ok(())
    }
    fn full(&mut self, bytes: usize) -> bool {
        if self.closing
            || self.finished
            || self.stats.pending_records == MAX_RECORDS
            || self.stats.pending_bytes + bytes > MAX_BYTES
        {
            self.stats.dropped_records += 1;
            return true;
        }
        false
    }
}
impl FileLogWriter {
    /// Append to a regular file. Symlinks are followed and the opened target is
    /// checked. New files on Unix are accessible only to their owner by default.
    pub fn new(path: &str) -> io::Result<Self> {
        Self::with_writer(open_log_file(Path::new(path))?)
    }

    #[cfg(all(test, any(target_os = "ios", all(unix, feature = "ffi"))))]
    pub(crate) fn with_test_writer(writer: impl Write + Send + 'static) -> io::Result<Self> {
        Self::with_writer(writer)
    }

    fn with_writer(writer: impl Write + Send + 'static) -> io::Result<Self> {
        let shared = Shared::new();
        let worker_shared = shared.clone();
        let worker = std::thread::Builder::new()
            .name("blazecore-file-log".into())
            .spawn(move || run_worker(worker_shared, writer))?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub fn stats(&self) -> FileLogStats {
        self.shared.state.lock().stats
    }

    /// True once the worker has released its writer, including after I/O failure.
    pub fn is_finished(&self) -> bool {
        self.shared.state.lock().finished
    }

    /// Wait for records accepted before this call, without closing the sink.
    /// This lifecycle operation must not be called from a relay worker.
    pub fn flush_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.wait_until(Instant::now() + timeout, false)
    }

    /// Stop admissions and drain until the deadline. On timeout, discard queued
    /// records and retain the worker handle: an in-flight OS write is not cancellable.
    pub fn shutdown_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.wait_until(Instant::now() + timeout, true)
    }

    fn wait_until(&self, deadline: Instant, shutdown: bool) -> io::Result<()> {
        let mut state = self.shared.state.lock();
        let target = state.flush_requested(shutdown);
        self.shared.changed.notify_all();
        while !state.complete(target, shutdown)? {
            state.check_time(deadline, shutdown)?;
            self.shared.changed.wait_until(&mut state, deadline);
        }
        drop(state);
        self.join_finished();
        Ok(())
    }
    fn join_finished(&self) {
        let mut worker = self.worker.lock();
        if worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let _ = worker.take().unwrap().join();
        }
    }
}

impl LogWriter for FileLogWriter {
    fn write_log(&self, _: &log::Record, formatted: &str) {
        if self.shared.state.lock().full(0) {
            return;
        }
        // Escape only a bounded prefix, including expansion and the line delimiter.
        let (line, truncated) = escaped_record(formatted);
        let mut state = self.shared.state.lock();
        if state.full(line.len()) {
            return;
        }
        state.stats.truncated_records += u64::from(truncated);
        state.stats.accepted_records += 1;
        state.stats.pending_records += 1;
        state.stats.pending_bytes += line.len();
        state.queue.push_back(line.into_boxed_str());
        self.shared.changed.notify_all();
    }

    fn flush(&self) {
        let _ = self.flush_timeout(FILE_LOG_FLUSH_TIMEOUT);
    }
}

impl Drop for FileLogWriter {
    fn drop(&mut self) {
        // Do not spend a second deadline after an explicit shutdown timed out.
        if !self.shared.state.lock().closing {
            let _ = self.shutdown_timeout(FILE_LOG_FLUSH_TIMEOUT);
        }
        // Dropping a still-running JoinHandle detaches it. It retains at most one
        // bounded record and the OS handle until that blocking call returns.
    }
}

fn open_log_file(path: &Path) -> io::Result<File> {
    let file = log_options().open(path)?;
    #[cfg(windows)]
    check_disk(&file)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target must be a regular file",
        ));
    }
    Ok(file)
}
fn log_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        // A FIFO can block during open, before we can examine its descriptor.
        options
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .mode(0o600);
    }
    options
}
#[cfg(windows)]
fn check_disk(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};

    // SAFETY: The File keeps its handle alive throughout this call.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target must be a regular file",
        ));
    }
    Ok(())
}

fn escaped_record(formatted: &str) -> (String, bool) {
    const TRUNCATED_SUFFIX: &str = " [truncated]\n";
    let mut line = String::with_capacity((formatted.len().saturating_add(1)).min(MAX_RECORD_BYTES));
    let mut truncated = false;
    for c in formatted.chars() {
        let (escape, encoded_len) = char_width(c);
        if line.len() + encoded_len > MAX_RECORD_BYTES - TRUNCATED_SUFFIX.len() {
            truncated = true;
            break;
        }
        if escape {
            line.extend(c.escape_default());
        } else {
            line.push(c);
        }
    }
    line.push_str(if truncated { TRUNCATED_SUFFIX } else { "\n" });
    (line, truncated)
}

fn char_width(c: char) -> (bool, usize) {
    let escape = c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let encoded_len = if escape {
        c.escape_default().count()
    } else {
        c.len_utf8()
    };
    (escape, encoded_len)
}

fn discard_queue(state: &mut State) {
    while let Some(line) = state.queue.pop_front() {
        state.stats.pending_records -= 1;
        state.stats.pending_bytes -= line.len();
        state.stats.dropped_records += 1;
    }
}

fn report_health(stats: FileLogStats) {
    // Never recurse through log:: or expose paths, errors, payloads, or credentials.
    let _ = writeln!(
        std::io::stderr(),
        "event=file_log_health version=1 sink_id={} dropped_records={} truncated_records={} io_errors={}",
        stats.sink_id,
        stats.dropped_records,
        stats.truncated_records,
        stats.io_errors,
    );
}

mod worker;
use worker::run_worker;

#[cfg(test)]
mod tests;
