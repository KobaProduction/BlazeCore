use super::*;
use std::sync::mpsc;

#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Stalled {
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
    output: Output,
    stall_flush: bool,
}

impl Stalled {
    fn wait(&mut self) {
        if let Some(entered) = self.entered.take() {
            entered.send(()).unwrap();
            self.release.recv().unwrap();
        }
    }
}

impl Write for Stalled {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.stall_flush {
            self.wait();
        }
        self.output.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.stall_flush {
            self.wait();
        }
        Ok(())
    }
}

struct Release(mpsc::Sender<()>);

impl Drop for Release {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

fn stalled(stall_flush: bool) -> (Arc<FileLogWriter>, mpsc::Receiver<()>, Release, Output) {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let output = Output::default();
    let writer = FileLogWriter::with_writer(Stalled {
        entered: Some(entered_tx),
        release: release_rx,
        output: output.clone(),
        stall_flush,
    })
    .unwrap();
    (Arc::new(writer), entered_rx, Release(release_tx), output)
}

fn emit(writer: &FileLogWriter, text: &str) {
    writer.write_log(&log::Record::builder().build(), text);
}

#[test]
fn stalled_storage_does_not_block_current_thread_relay_and_drops_newest_in_order() {
    let (writer, entered, release, output) = stalled(false);
    emit(&writer, "first");
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let stats = relay::exercise(&writer, release);
    assert_eq!(stats.pending_records, MAX_RECORDS);
    assert!(stats.pending_bytes <= MAX_BYTES);
    assert_eq!(stats.dropped_records, 1001 - MAX_RECORDS as u64);
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    let expected = format!(
        "first\n{}",
        (0..255).map(|n| format!("{n}\n")).collect::<String>()
    );
    assert_eq!(*output.0.lock(), expected.as_bytes());
    assert_eq!(writer.stats().pending_bytes, 0);
}

#[test]
fn byte_limit_includes_inflight_record_and_escaping_expansion() {
    let (writer, entered, release, _) = stalled(false);
    let large = "\u{202e}".repeat(MAX_RECORD_BYTES);
    emit(&writer, &large);
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let escaped_len = escaped_record(&large).0.len();
    assert_eq!(writer.stats().pending_records, 1);
    assert_eq!(writer.stats().pending_bytes, escaped_len);
    for _ in 0..MAX_RECORDS {
        emit(&writer, &large);
    }
    check_byte_limit(writer.stats(), escaped_len);
    drop(release);
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
}

fn check_byte_limit(stats: FileLogStats, escaped_len: usize) {
    assert!(stats.pending_records < MAX_RECORDS);
    assert!(stats.pending_bytes <= MAX_BYTES);
    assert!(stats.pending_bytes > MAX_BYTES - MAX_RECORD_BYTES);
    assert!(stats.dropped_records > 0);
    assert_eq!(stats.accepted_records as usize, MAX_BYTES / escaped_len);
    assert_eq!(stats.pending_records as u64, stats.accepted_records);
    assert_eq!(stats.pending_bytes, stats.pending_records * escaped_len);
    assert_eq!(stats.truncated_records, stats.accepted_records);
}

#[test]
fn escaped_records_are_bounded_valid_unicode_and_single_line() {
    for input in ["\u{1b}\n\r\0".repeat(20000), "\u{65e5}".repeat(20000)] {
        let (line, truncated) = escaped_record(&input);
        assert!(truncated);
        assert!(line.len() <= MAX_RECORD_BYTES);
        assert!(line.ends_with(" [truncated]\n"));
        assert_eq!(line.lines().count(), 1);
        assert!(line.chars().all(|c| !c.is_control() || c == '\n'));
    }
}

#[test]
fn shutdown_deadline_discards_backlog_and_does_not_wait_again_on_drop() {
    let (writer, entered, release, _) = stalled(false);
    emit(&writer, "blocked");
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    emit(&writer, "queued");
    check_deadline(&writer);
    let stats = writer.stats();
    assert_eq!(stats.pending_records, 1);
    assert_eq!(stats.dropped_records, 1);
    emit(&writer, "after close");
    assert_eq!(writer.stats().dropped_records, 2);
    let worker = writer.worker.lock().take().unwrap();
    let started = Instant::now();
    drop(writer);
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(release);
    worker.join().unwrap();
}

fn check_deadline(writer: &FileLogWriter) {
    let started = Instant::now();
    assert_eq!(
        writer
            .shutdown_timeout(Duration::from_millis(30))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!writer.is_finished());
    assert!(writer.worker.lock().is_some());
}

#[test]
fn stalled_flush_is_bounded_and_recoverable() {
    let (writer, entered, release, _) = stalled(true);
    emit(&writer, "written");
    assert_eq!(
        writer
            .flush_timeout(Duration::from_millis(30))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    emit(&writer, "after flush timeout");
    drop(release);
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(writer.stats().written_records, 2);
}

struct FailingWriter {
    fail_on_flush: bool,
}

impl Write for FailingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail_on_flush {
            Ok(bytes.len())
        } else {
            Err(io::Error::other("private write error"))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.fail_on_flush {
            Err(io::Error::other("private flush error"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn write_and_flush_errors_close_sink_without_recursive_logging() {
    for fail_on_flush in [false, true] {
        let writer = FileLogWriter::with_writer(FailingWriter { fail_on_flush }).unwrap();
        emit(&writer, "test");
        if fail_on_flush {
            wait_for_write(&writer);
        }
        assert!(writer.shutdown_timeout(Duration::from_secs(2)).is_err());
        let failed = writer.stats();
        assert_eq!(failed.accepted_records, 1);
        assert_eq!(failed.written_records, u64::from(fail_on_flush));
        assert_eq!(failed.dropped_records, u64::from(!fail_on_flush));
        emit(&writer, "after failure");
        let stats = writer.stats();
        assert_eq!(stats.io_errors, 1);
        assert_eq!(stats.pending_records, 0);
        assert_eq!(stats.pending_bytes, 0);
        assert_eq!(stats.dropped_records, failed.dropped_records + 1);
        assert!(writer.is_finished());
    }
}

fn wait_for_write(writer: &FileLogWriter) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut state = writer.shared.state.lock();
    while state.stats.written_records != 1 {
        assert!(Instant::now() < deadline);
        writer.shared.changed.wait_until(&mut state, deadline);
    }
}

#[test]
fn flush_barrier_and_drop_drain_normal_writer() {
    let output = Output::default();
    let writer = FileLogWriter::with_writer(output.clone()).unwrap();
    emit(&writer, "first");
    writer.flush_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(*output.0.lock(), b"first\n");
    emit(&writer, "second");
    drop(writer);
    assert_eq!(*output.0.lock(), b"first\nsecond\n");
}

#[test]
fn open_failure_is_explicit() {
    let directory = tempfile::tempdir().unwrap();
    assert!(FileLogWriter::new(directory.path().to_str().unwrap()).is_err());
}

#[cfg(unix)]
#[test]
fn log_file_open_follows_regular_links_and_creates_private_files() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("blazecore.log");
    let file = open_log_file(&target).unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    // SAFETY: The live File owns a valid descriptor for this read-only query.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    drop(file);

    let link = directory.path().join("current.log");
    symlink(&target, &link).unwrap();
    let writer = FileLogWriter::new(link.to_str().unwrap()).unwrap();
    emit(&writer, "via link");
    writer.flush_timeout(FILE_LOG_FLUSH_TIMEOUT).unwrap();
    assert_eq!(std::fs::read(target).unwrap(), b"via link\n");
}

#[cfg(unix)]
#[test]
fn log_file_open_rejects_an_open_fifo_target() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{OpenOptionsExt as _, symlink};

    let directory = tempfile::tempdir().unwrap();
    let fifo = directory.path().join("pipe");
    let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: The CString is NUL-terminated and lives through mkfifo.
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let _reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let link = directory.path().join("current.log");
    symlink(&fifo, &link).unwrap();

    let error = open_log_file(&link).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "log target must be a regular file");
}

mod flush;
mod relay;
#[test]
fn earlier_flush_completes_before_later_flush_or_shutdown_target() {
    for shutdown in [false, true] {
        flush::exercise(shutdown);
    }
}

#[test]
fn finished_sink_flush_returns_immediately_after_timeout_discards_records() {
    let (writer, entered, release, _) = stalled(false);
    emit(&writer, "A");
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    emit(&writer, "B");
    assert_eq!(
        writer.shutdown_timeout(Duration::ZERO).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    drop(release);
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    assert!(writer.is_finished());
    check_discard(&writer);
    check_broken(&writer);
}

fn check_broken(writer: &FileLogWriter) {
    let began = Instant::now();
    assert_eq!(
        writer
            .flush_timeout(Duration::from_secs(2))
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(began.elapsed() < Duration::from_secs(1));
}

fn check_discard(writer: &FileLogWriter) {
    let stats = writer.stats();
    assert_eq!(stats.accepted_records, 2);
    assert_eq!(stats.written_records, 1);
    assert_eq!(stats.dropped_records, 1);
}

#[test]
fn fresh_sink_flush_completes_without_accepting_records() {
    let writer = FileLogWriter::with_writer(Output::default()).unwrap();
    assert_eq!(writer.shared.state.lock().flushed_through, None);
    let began = Instant::now();
    writer.flush_timeout(Duration::from_secs(2)).unwrap();
    assert!(began.elapsed() < Duration::from_secs(1));
    assert_eq!(writer.shared.state.lock().flushed_through, Some(0));
    let stats = writer.stats();
    assert_eq!(stats.accepted_records, 0);
    assert_eq!(stats.written_records, 0);
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
}

#[test]
fn finished_sink_flush_succeeds_after_clean_shutdown() {
    let writer = FileLogWriter::with_writer(Output::default()).unwrap();
    emit(&writer, "A");
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    assert!(writer.is_finished());
    writer.flush_timeout(Duration::ZERO).unwrap();
    assert_eq!(writer.shared.state.lock().flushed_through, Some(1));
}

use relay::{assert_output_matches_admissions, emit_concurrent_producers};

#[test]
fn concurrent_producers_preserve_bounds_and_each_producers_order() {
    for large in [false, true] {
        let (writer, entered, release, output) = stalled(false);
        emit(&writer, "prime");
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        emit_concurrent_producers(&writer, large);
        let pending = writer.stats();
        drop(release);
        writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
        check_pending(pending);

        assert_output_matches_admissions(&output, pending);
        let finished = writer.stats();
        assert_eq!(finished.written_records, pending.accepted_records);
        assert_eq!(finished.pending_records, 0);
        assert_eq!(finished.pending_bytes, 0);
    }
}

fn check_pending(pending: FileLogStats) {
    assert_eq!(pending.accepted_records + pending.dropped_records, 513);
    assert_eq!(pending.pending_records as u64, pending.accepted_records);
    assert_eq!(pending.written_records, 0);
    assert!(pending.pending_records <= MAX_RECORDS);
    assert!(pending.pending_bytes <= MAX_BYTES);
    assert!(pending.dropped_records > 0);
}

#[test]
fn concurrent_producers_racing_shutdown_leave_no_pending_records() {
    let writer = Arc::new(FileLogWriter::with_writer(Output::default()).unwrap());
    let start = Arc::new(std::sync::Barrier::new(5));
    emit(&writer, "prime");
    let producers = relay::producers(&writer, &start);
    start.wait();
    writer.shutdown_timeout(Duration::from_secs(2)).unwrap();
    for producer in producers {
        producer.join().unwrap();
    }
    let stats = writer.stats();
    assert_eq!(stats.accepted_records + stats.dropped_records, 513);
    assert_eq!(stats.written_records, stats.accepted_records);
    assert_eq!(stats.pending_records, 0);
    assert_eq!(stats.pending_bytes, 0);
}
